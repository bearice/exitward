package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

// RunOnce atomically leases due alerts from alert_outbox and dispatches them.
func (d *Dispatcher) RunOnce(ctx context.Context) (int, error) {
	alerts, err := d.store.ClaimPendingAlerts(ctx, 20, time.Now().UTC(), ClaimLease)
	if err != nil {
		return 0, err
	}
	sentCount := 0
	for _, a := range alerts {
		delivered, err := d.sendAlert(ctx, a)
		if err == nil {
			if err := d.store.MarkAlertResult(ctx, a.ID, true, "", nil); err != nil {
				return sentCount, err
			}
			if delivered {
				sentCount++
			}
			continue
		}
		var next *time.Time
		if a.Attempts < 5 {
			backoff := time.Duration(1<<min(a.Attempts, 5)) * 15 * time.Second
			t := time.Now().UTC().Add(backoff)
			next = &t
		}
		if err := d.store.MarkAlertResult(ctx, a.ID, false, err.Error(), next); err != nil {
			return sentCount, err
		}
	}
	return sentCount, nil
}

func (d *Dispatcher) sendAlert(ctx context.Context, a store.AlertOutboxRecord) (bool, error) {
	var errs []string
	attempted := false

	if d.cfg.SMTP.Enabled && len(d.cfg.SMTP.To) > 0 && d.cfg.SMTP.Host != "" {
		attempted = true
		if err := d.sendSMTP(ctx, a); err != nil {
			errs = append(errs, "smtp: "+err.Error())
		}
	}
	for _, wh := range d.cfg.Webhooks {
		if !wh.Enabled || wh.URL == "" {
			continue
		}
		attempted = true
		if err := d.sendWebhook(ctx, wh, a); err != nil {
			errs = append(errs, fmt.Sprintf("webhook(%s): %v", wh.Name, err))
		}
	}
	if !attempted {
		return false, nil
	}
	if len(errs) > 0 {
		return false, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return true, nil
}

func (d *Dispatcher) sendSMTP(ctx context.Context, a store.AlertOutboxRecord) error {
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
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s",
		sanitizeHeader(d.cfg.SMTP.From),
		sanitizeHeader(strings.Join(d.cfg.SMTP.To, ", ")),
		sanitizeHeader(a.Title),
		a.Body,
	)
	if _, err := io.WriteString(w, msg); err != nil {
		_ = w.Close()
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func (d *Dispatcher) sendWebhook(ctx context.Context, wh config.WebhookConfig, a store.AlertOutboxRecord) error {
	payload := map[string]any{
		"id":             a.ID,
		"network_id":     a.NetworkID,
		"review_item_id": a.ReviewItemID,
		"severity":       a.Severity,
		"title":          a.Title,
		"body":           a.Body,
		"created_at":     a.CreatedAt.UTC().Format(time.RFC3339),
	}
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

func sanitizeHeader(s string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(strings.TrimSpace(s))
}
