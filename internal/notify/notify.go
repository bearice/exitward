package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/smtp"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/store"
)

type Dispatcher struct {
	store  store.Store
	cfg    config.NotificationsConfig
	client *http.Client
	logger *slog.Logger
}

// WithLogger sets the logger for dispatcher warnings (default slog.Default).
func (d *Dispatcher) WithLogger(l *slog.Logger) *Dispatcher {
	d.logger = l
	return d
}

func (d *Dispatcher) log() *slog.Logger {
	if d.logger != nil {
		return d.logger
	}
	return slog.Default()
}

func NewDispatcher(st store.Store, cfg config.NotificationsConfig) *Dispatcher {
	return &Dispatcher{
		store: st,
		cfg:   cfg,
		client: &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// ClaimLease is how long a claimed alert is held by one dispatcher before
// another may claim it again; an in-flight send finishes well within it.
const ClaimLease = 2 * time.Minute

// Retry policy.
//
// Ordinary alerts are retried DefaultRetries times with exponential backoff
// from 15 s (15 s, 30 s, 1 min, 2 min, 4 min: about 8 minutes) and then
// marked failed; they describe the moment (a new destination, an adapter
// fault), are also visible as review items and gateway health, and a flood
// of hours-old ones when the internet returns would bury the current ones.
//
// Gateway liveness notices (lost / recovered, see package gatewayhealth) are
// often the only record of an outage, and the gateway that was lost may be
// the site's internet router, so the server cannot deliver them until that
// link is back, which can take far longer than 8 minutes. They are retried
// with the same backoff capped at LivenessMaxBackoff until LivenessRetryFor
// has passed since the notice was created (created_at is persisted, so the
// deadline survives a server restart): 72 hours outlasts a long home or ISP
// outage including one that starts on a Friday evening and is fixed on the
// Monday, and the cap delivers the notice within about 5 minutes of the link
// returning. After 72 hours it is too old to act on and stops, so a
// permanently broken channel does not retry for ever. At most one liveness
// notice per outage transition exists and the cost of a retry is one request
// per channel every 5 minutes, so this cannot flood.
//
// Every channel is retried together, so a channel that accepted a notice gets
// it again on the next retry. Once any channel has accepted a liveness notice
// the outage has been reported, and the notice falls back to the ordinary
// limit (no further retries once it has had DefaultRetries attempts); the
// row's last_error keeps the PartialDeliveryPrefix marker for that.
const (
	DefaultRetries        = 5
	RetryBaseBackoff      = 15 * time.Second
	LivenessRetryFor      = 72 * time.Hour
	LivenessMaxBackoff    = 5 * time.Minute
	PartialDeliveryPrefix = "partially delivered: "
	// MaxOrdinaryAge is the age after which an ordinary alert is no longer
	// sent: it can only still be pending if no dispatcher ran for that long
	// (server down, or rows written before a channel existed), and a burst of
	// stale alerts must not follow.
	MaxOrdinaryAge = time.Hour
	// UndeliveredPrefix starts last_error of an alert recorded as failed
	// without any send attempt (no channel, excluded category, too old).
	// Such rows are never retried and are pruned after a day.
	UndeliveredPrefix = "undelivered: "
	// OrderRecheck is the shortest time a liveness notice waiting for an
	// earlier notice about the same gateway is put back for.
	OrderRecheck = 15 * time.Second
)

// IsLivenessAlert reports whether a is a gateway liveness notice
// (dedup key agent_lost:<network>:<agent>:<lost_at> or agent_recovered:...,
// and not tied to a review).
func IsLivenessAlert(a store.AlertOutboxRecord) bool {
	_, ok := livenessGroup(a.DedupKey)
	return ok && a.ReviewItemID == ""
}

// Category classifies a for notifications.categories by how it was
// produced, never by its title: review alerts carry their review item ID;
// gateway health alerts (liveness notices and adapter health) are not tied
// to a review and have an agent_lost:, agent_recovered: or agent_health:
// dedup key. Anything else is "other", which only an empty filter delivers.
func Category(a store.AlertOutboxRecord) string {
	if a.ReviewItemID != "" {
		return config.AlertCategoryReview
	}
	for _, p := range []string{"agent_lost:", "agent_recovered:", "agent_health:"} {
		if strings.HasPrefix(a.DedupKey, p) {
			return config.AlertCategoryGatewayHealth
		}
	}
	return "other"
}

// undeliverable returns why a cannot be delivered now and never will be
// (recorded with UndeliveredPrefix and not retried), or "".
func (d *Dispatcher) undeliverable(a store.AlertOutboxRecord, now time.Time) string {
	if !d.cfg.AnyChannelEnabled() {
		return "no notification channel is enabled"
	}
	if cat := Category(a); !d.cfg.DeliversCategory(cat) {
		return fmt.Sprintf("category %s is not in notifications.categories", cat)
	}
	if !IsLivenessAlert(a) && now.Sub(a.CreatedAt) > MaxOrdinaryAge {
		return fmt.Sprintf("older than %s before it could be sent", MaxOrdinaryAge)
	}
	return ""
}

// livenessGroup returns the "<network>:<agent>:" part of a liveness dedup key.
func livenessGroup(dedupKey string) (string, bool) {
	for _, p := range []string{"agent_lost:", "agent_recovered:"} {
		if rest, ok := strings.CutPrefix(dedupKey, p); ok {
			i := strings.LastIndexByte(rest, ':')
			if i <= 0 {
				return "", false
			}
			return rest[:i+1], true
		}
	}
	return "", false
}

// LivenessKeyPrefixes returns the dedup key prefixes of every liveness notice
// about the same gateway as a (nil if it is not a liveness notice).
func LivenessKeyPrefixes(a store.AlertOutboxRecord) []string {
	g, ok := livenessGroup(a.DedupKey)
	if !ok || a.ReviewItemID != "" {
		return nil
	}
	return []string{"agent_lost:" + g, "agent_recovered:" + g}
}

// NextRetry returns when a failed alert is retried, or nil when it is given
// up. attempts is the number of attempts before this one; partial is true
// when some channel has accepted the alert.
func NextRetry(a store.AlertOutboxRecord, partial bool, now time.Time) *time.Time {
	backoff := time.Duration(1<<min(a.Attempts, 5)) * RetryBaseBackoff
	if IsLivenessAlert(a) && !partial {
		backoff = min(backoff, LivenessMaxBackoff)
		if now.Sub(a.CreatedAt) >= LivenessRetryFor {
			return nil
		}
		t := now.Add(backoff)
		return &t
	}
	if a.Attempts >= DefaultRetries {
		return nil
	}
	t := now.Add(backoff)
	return &t
}

// RunOnce atomically leases due alerts from alert_outbox and dispatches them.
//
// An alert that cannot be delivered (no usable channel, a category excluded
// by notifications.categories, or an ordinary alert older than
// MaxOrdinaryAge) is recorded as failed with an UndeliveredPrefix reason and
// never retried, so enabling a channel later sends no burst of old alerts.
// An alert is only recorded as sent when every channel accepted it.
//
// Liveness notices about one gateway are delivered in the order they were
// created: one is not sent while an earlier one about the same gateway is
// still pending (for example a recovery notice waiting for the internet
// while the gateway is lost again); it is put back until that one is done.
// A failing notice is only claimed again when its retry is due, so it never
// holds up other alerts for longer than its own send attempt.
func (d *Dispatcher) RunOnce(ctx context.Context) (int, error) {
	alerts, err := d.store.ClaimPendingAlerts(ctx, 20, time.Now().UTC(), ClaimLease)
	if err != nil {
		return 0, err
	}
	sentCount := 0
	for _, a := range alerts {
		if why := d.undeliverable(a, time.Now().UTC()); why != "" {
			if err := d.store.MarkAlertResult(ctx, a.ID, false, UndeliveredPrefix+why, nil); err != nil {
				return sentCount, err
			}
			continue
		}
		if Category(a) == config.AlertCategoryReview && d.cfg.HoldsForDigest(a.Severity) {
			// Kept for the daily digest: neither sent alone nor failed.
			if err := d.store.HoldAlert(ctx, a.ID); err != nil {
				return sentCount, err
			}
			continue
		}
		if prefixes := LivenessKeyPrefixes(a); prefixes != nil {
			found, next, err := d.store.OlderPendingAlert(ctx, prefixes, a)
			if err != nil {
				return sentCount, err
			}
			if found {
				if floor := time.Now().UTC().Add(OrderRecheck); next.Before(floor) {
					next = floor
				}
				if err := d.store.DeferAlert(ctx, a.ID, next); err != nil {
					return sentCount, err
				}
				continue
			}
		}
		delivered, accepted, err := d.sendAlert(ctx, a)
		if err == nil && !delivered {
			err = errors.New("no notification channel is enabled")
		}
		if err == nil {
			if err := d.store.MarkAlertResult(ctx, a.ID, true, "", nil); err != nil {
				return sentCount, err
			}
			sentCount++
			continue
		}
		msg := err.Error()
		partial := false
		if IsLivenessAlert(a) && (accepted > 0 || strings.HasPrefix(a.LastError, PartialDeliveryPrefix)) {
			partial = true
			msg = PartialDeliveryPrefix + msg
		}
		next := NextRetry(a, partial, time.Now().UTC())
		if err := d.store.MarkAlertResult(ctx, a.ID, false, msg, next); err != nil {
			return sentCount, err
		}
	}
	return sentCount, nil
}

// sendAlert sends a to every enabled channel. It reports whether any
// channel was configured, how many channels accepted it, and the joined
// errors of the channels that did not.
func (d *Dispatcher) sendAlert(ctx context.Context, a store.AlertOutboxRecord) (bool, int, error) {
	var errs []string
	attempted := false
	accepted := 0

	if d.cfg.SMTP.Enabled && len(d.cfg.SMTP.To) > 0 && d.cfg.SMTP.Host != "" {
		attempted = true
		if err := d.sendSMTP(ctx, a); err != nil {
			errs = append(errs, "smtp: "+err.Error())
		} else {
			accepted++
		}
	}
	for _, wh := range d.cfg.Webhooks {
		if !wh.Enabled || wh.URL == "" {
			continue
		}
		attempted = true
		if err := d.sendWebhook(ctx, wh, a); err != nil {
			errs = append(errs, fmt.Sprintf("webhook(%s): %v", wh.Name, err))
		} else {
			accepted++
		}
	}
	if !attempted {
		return false, 0, nil
	}
	if len(errs) > 0 {
		return false, accepted, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return true, accepted, nil
}

func (d *Dispatcher) sendSMTP(ctx context.Context, a store.AlertOutboxRecord) error {
	return d.sendMail(ctx, a.Title, a.Body, "alert-"+a.ID)
}

// sendMail delivers one text mail to every notifications.smtp recipient.
func (d *Dispatcher) sendMail(ctx context.Context, subject, body, idPart string) error {
	msg, err := buildMessage(d.cfg.SMTP.From, d.cfg.SMTP.To, subject, body, idPart, time.Now())
	if err != nil {
		return err
	}
	port := d.cfg.SMTP.Port
	if port <= 0 {
		port = 587
	}
	addr := net.JoinHostPort(d.cfg.SMTP.Host, fmt.Sprintf("%d", port))
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	c, err := smtp.NewClient(conn, d.cfg.SMTP.Host)
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer c.Close()

	if d.cfg.SMTP.StartTLS {
		ok, _ := c.Extension("STARTTLS")
		if !ok {
			return errors.New("smtp server does not advertise required STARTTLS")
		}
		if err := c.StartTLS(&tls.Config{ServerName: d.cfg.SMTP.Host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	}
	user := config.ResolveSecret(d.cfg.SMTP.Username, d.cfg.SMTP.UsernameEnv)
	pass := config.ResolveSecret(d.cfg.SMTP.Password, d.cfg.SMTP.PasswordEnv)
	if user != "" {
		if err := c.Auth(smtp.PlainAuth("", user, pass, d.cfg.SMTP.Host)); err != nil {
			return err
		}
	}
	if err := c.Mail(sanitizeHeader(d.cfg.SMTP.From)); err != nil {
		return err
	}
	for _, rcpt := range d.cfg.SMTP.To {
		if err := c.Rcpt(sanitizeHeader(rcpt)); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		_ = w.Close()
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func (d *Dispatcher) sendWebhook(ctx context.Context, wh config.WebhookConfig, a store.AlertOutboxRecord) error {
	return d.postWebhook(ctx, wh, map[string]any{
		"type":           "alert",
		"id":             a.ID,
		"network_id":     a.NetworkID,
		"review_item_id": a.ReviewItemID,
		"severity":       a.Severity,
		"title":          a.Title,
		"body":           a.Body,
		"created_at":     a.CreatedAt.UTC().Format(time.RFC3339),
	})
}

// postWebhook POSTs payload as JSON to wh.
func (d *Dispatcher) postWebhook(ctx context.Context, wh config.WebhookConfig, payload map[string]any) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	timeout := time.Duration(wh.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, wh.URL, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := config.ResolveSecret(wh.BearerToken, wh.BearerTokenEnv); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// sanitizeHeader makes an address or list header value safe: every
// control character (CR, LF, NUL, ...) is removed.
func sanitizeHeader(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s))
}
