package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/store"
)

// Digest delivery.
//
// With notifications.digest.enabled, review alerts below
// digest.immediate_min_severity are held (status held) instead of sent.
// Once per local day at digest.time the first dispatcher tick after that
// time opens the period's digest row (store.OpenAlertDigest, unique per
// period key), which takes every held alert created before that time and
// folds in any earlier digest that was never sent. The digest is then
// claimed and sent; a failed send is retried with backoff capped at
// DigestMaxBackoff until it succeeds or the next period's digest merges
// it, so an internet outage of hours delays the mail but never produces
// two for one period. The first row ever is an anchor recorded as skipped,
// so switching the digest on sends nothing until the next scheduled time.
const (
	DigestMaxBackoff = 5 * time.Minute
	// digestMaxImmediate caps the listed critical alerts already mailed.
	digestMaxImmediate = 5
)

// DigestPeriodFor returns the key (local date) and UTC time of the latest
// scheduled digest time not after now.
func DigestPeriodFor(c config.DigestConfig, now time.Time) (string, time.Time) {
	loc := c.Location()
	h, m, err := c.ClockTime()
	if err != nil {
		h, m = 9, 0
	}
	l := now.In(loc)
	s := time.Date(l.Year(), l.Month(), l.Day(), h, m, 0, 0, loc)
	if s.After(l) {
		s = time.Date(l.Year(), l.Month(), l.Day()-1, h, m, 0, 0, loc)
	}
	return s.Format("2006-01-02"), s.UTC()
}

// digestBackoff is the wait before retry attempt n+1 of a digest.
func digestBackoff(attempts int) time.Duration {
	return min(time.Duration(1<<min(attempts, 5))*RetryBaseBackoff, DigestMaxBackoff)
}

// RunDigest opens the current period's digest if it is due and sends the
// oldest pending digest whose retry is due. It reports whether a digest was
// sent.
func (d *Dispatcher) RunDigest(ctx context.Context, now time.Time) (bool, error) {
	if !d.cfg.Digest.Enabled {
		return false, nil
	}
	key, end := DigestPeriodFor(d.cfg.Digest, now)
	opened, err := d.store.OpenAlertDigest(ctx, store.DigestPeriod{Key: key, End: end, Now: now.UTC()})
	if err != nil {
		return false, err
	}
	if opened != nil && opened.IgnoredFuture > 0 {
		d.log().Warn("alert digest: ignored digest periods dated in the future (the clock was stepped forward earlier); digests continue from now",
			"ignored", opened.IgnoredFuture, "period", key)
	}
	dg, err := d.store.ClaimAlertDigest(ctx, now.UTC(), ClaimLease)
	if err != nil || dg == nil {
		return false, err
	}
	next := now.UTC().Add(digestBackoff(dg.Attempts))
	if !d.cfg.AnyChannelEnabled() {
		return false, d.store.MarkAlertDigestResult(ctx, dg.ID, false, "no notification channel is enabled", next)
	}
	items, err := d.store.ListAlertDigestItems(ctx, dg.ID)
	if err != nil {
		return false, err
	}
	stats, err := d.store.AlertDigestStats(ctx, dg.PeriodStart, dg.PeriodEnd, immediateSeverities(d.cfg.Digest.ImmediateSeverity()))
	if err != nil {
		return false, err
	}
	dm := RenderDigest(d.cfg.Digest, *dg, items, stats)
	accepted, sendErr := d.sendDigest(ctx, *dg, dm)
	if sendErr == nil || accepted > 0 {
		// One channel accepting it is a delivered digest: retrying would
		// send that channel a second copy.
		msg := ""
		if sendErr != nil {
			msg = PartialDeliveryPrefix + sendErr.Error()
		}
		return true, d.store.MarkAlertDigestResult(ctx, dg.ID, true, msg, time.Time{})
	}
	return false, d.store.MarkAlertDigestResult(ctx, dg.ID, false, sendErr.Error(), next)
}

// immediateSeverities lists the severities at or above min.
func immediateSeverities(min string) []string {
	var out []string
	for _, s := range []string{"info", "medium", "high", "critical"} {
		if config.SeverityRank(s) >= config.SeverityRank(min) {
			out = append(out, s)
		}
	}
	return out
}

// DigestMessage is a rendered digest.
type DigestMessage struct {
	Subject        string
	Body           string
	Alerts         int
	Groups         int
	NewGroups      int
	OpenReviews    int
	ImmediateCount int
	ConsoleOnly    int
}

func (d *Dispatcher) sendDigest(ctx context.Context, dg store.AlertDigestRecord, m DigestMessage) (int, error) {
	var errs []string
	accepted := 0
	if d.cfg.SMTP.Enabled && len(d.cfg.SMTP.To) > 0 && d.cfg.SMTP.Host != "" {
		if err := d.sendMail(ctx, m.Subject, m.Body, "digest-"+dg.ID); err != nil {
			errs = append(errs, "smtp: "+err.Error())
		} else {
			accepted++
		}
	}
	for _, wh := range d.cfg.Webhooks {
		if !wh.Enabled || wh.URL == "" {
			continue
		}
		payload := map[string]any{
			"type":            "digest",
			"id":              dg.ID,
			"period_start":    dg.PeriodStart.UTC().Format(time.RFC3339),
			"period_end":      dg.PeriodEnd.UTC().Format(time.RFC3339),
			"title":           m.Subject,
			"body":            cleanBody(m.Body),
			"alert_count":     m.Alerts,
			"target_count":    m.Groups,
			"new_targets":     m.NewGroups,
			"open_reviews":    m.OpenReviews,
			"immediate_count": m.ImmediateCount,
			"console_only":    m.ConsoleOnly,
		}
		if err := d.postWebhook(ctx, wh, payload); err != nil {
			errs = append(errs, fmt.Sprintf("webhook(%s): %v", wh.Name, err))
		} else {
			accepted++
		}
	}
	if len(errs) > 0 {
		return accepted, errors.New(strings.Join(errs, "; "))
	}
	return accepted, nil
}

// digestGroup is one host -> target line of a digest.
type digestGroup struct {
	host, role, target string
	protected          bool
	ports              []string
	alerts             int
	severity           string
	risk               int
	isNew, open        bool
	reasons            []string
	signature          string
	sid                string
	staleName          string
	first              time.Time
}

// strongDigestReasons are evidence of possible harm; a pair with one of
// them is listed before pairs that only looked unusual.
var strongDigestReasons = map[string]bool{
	"ids_alert": true, "ti_hit": true, "beacon_suspected": true, "large_upload": true,
	"policy_denied": true, "newly_registered_domain": true, "cardinality_overflow": true,
}

// tier ranks a pair for the digest: 2 strong signal (IDS, threat
// intelligence, beacon, large upload, policy deny, new domain, a flood of
// new destinations); 1 new behaviour of a device (first contact); 0 only
// how the connection looked (bare IP, no SNI, not on the allow list).
func (g *digestGroup) tier() int {
	t := 0
	for _, r := range g.reasons {
		if strongDigestReasons[r] {
			return 2
		}
		if r == "first_seen" {
			t = 1
		}
	}
	return t
}

// reasonWords explains trigger reasons in plain words.
var reasonWords = map[string]string{
	"raw_ip":                  "connection to a bare IP (no DNS name seen)",
	"sni_is_ip":               "TLS/HTTP name is a bare IP",
	"no_sni":                  "TLS without a server name",
	"first_seen":              "first contact",
	"unapproved_egress":       "not on the allow list",
	"ti_hit":                  "threat intelligence match",
	"policy_denied":           "blocked by policy",
	"beacon_suspected":        "regular beacon-like timing or long tunnel",
	"newly_registered_domain": "newly registered domain",
	"cardinality_overflow":    "too many new destinations (host cap reached)",
	"large_upload":            "large upload to a new destination",
}

func plainReasons(g *digestGroup) string {
	var parts []string
	for _, r := range g.reasons {
		if r == "ids_alert" {
			s := "IDS alert"
			if g.signature != "" {
				s = "IDS: " + readableSignature(g.signature)
			}
			parts = append(parts, s)
			continue
		}
		if w, ok := reasonWords[r]; ok {
			parts = append(parts, w)
		} else {
			parts = append(parts, r)
		}
	}
	if g.staleName != "" {
		parts = append(parts, "earlier resolved as "+g.staleName)
	}
	return strings.Join(parts, "; ")
}

// RenderDigest builds the digest mail. Every value taken from traffic is
// stripped of control characters and length-capped; the subject holds only
// counts and the date.
func RenderDigest(c config.DigestConfig, dg store.AlertDigestRecord, items []store.DigestItem, st store.DigestStats) DigestMessage {
	loc := c.Location()
	groups := map[string]*digestGroup{}
	var order []string
	sevCount := map[string]int{}
	resolved := 0
	hosts := map[string]bool{}
	for _, it := range items {
		sevCount[it.Severity]++
		host := it.HostName
		if host == "" {
			host = it.HostID
		}
		target := it.Target
		if target == "" {
			target = "(review " + it.ReviewItemID + " no longer exists)"
		}
		k := it.NetworkID + "\x00" + it.HostID + "\x00" + target
		g := groups[k]
		if g == nil {
			g = &digestGroup{host: host, role: it.HostRole, protected: it.HostProtected, target: target, first: it.CreatedAt}
			groups[k] = g
			order = append(order, k)
		}
		g.alerts++
		if config.SeverityRank(it.Severity) > config.SeverityRank(g.severity) {
			g.severity = it.Severity
		}
		g.risk = max(g.risk, it.Risk)
		if !it.ReviewCreatedAt.Before(dg.PeriodStart) {
			g.isNew = true
		}
		if store.IsActiveReviewStatus(it.ReviewStatus) {
			g.open = true
		}
		if it.Proto != "" {
			p := fmt.Sprintf("%s/%d", it.Proto, it.Port)
			if it.Port == 0 {
				p = it.Proto
			}
			if !containsStr(g.ports, p) {
				g.ports = append(g.ports, p)
			}
		}
		var rs []string
		_ = json.Unmarshal([]byte(it.ReasonsJSON), &rs)
		for _, r := range rs {
			if !containsStr(g.reasons, r) {
				g.reasons = append(g.reasons, r)
			}
		}
		var ev map[string]any
		_ = json.Unmarshal([]byte(it.EvidenceJSON), &ev)
		if s, _ := ev["signature"].(string); s != "" && g.signature == "" {
			g.signature = s
		}
		if s, _ := ev["dns_stale_name"].(string); s != "" && g.staleName == "" {
			g.staleName = s
		}
	}
	list := make([]*digestGroup, 0, len(order))
	newGroups := 0
	for _, k := range order {
		g := groups[k]
		if !g.open {
			resolved++
			continue
		}
		hosts[k[:strings.LastIndexByte(k, 0)]] = true
		if g.isNew {
			newGroups++
		}
		list = append(list, g)
	}
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if ta, tb := a.tier(), b.tier(); ta != tb {
			return ta > tb
		}
		if ra, rb := config.SeverityRank(a.severity), config.SeverityRank(b.severity); ra != rb {
			return ra > rb
		}
		if a.isNew != b.isNew {
			return a.isNew
		}
		if a.risk != b.risk {
			return a.risk > b.risk
		}
		if a.alerts != b.alerts {
			return a.alerts > b.alerts
		}
		return a.host < b.host
	})

	var b strings.Builder
	tf := func(t time.Time) string { return t.In(loc).Format("2006-01-02 15:04") }
	fmt.Fprintf(&b, "Exitward daily digest, %s to %s (%s)\n\n", tf(dg.PeriodStart), tf(dg.PeriodEnd), loc.String())
	var sevParts []string
	for _, s := range []string{"critical", "high", "medium", "info"} {
		if n := sevCount[s]; n > 0 {
			sevParts = append(sevParts, fmt.Sprintf("%d %s", n, s))
		}
	}
	fmt.Fprintf(&b, "Alerts held for this digest: %d (%s)\n", len(items), strings.Join(sevParts, ", "))
	fmt.Fprintf(&b, "Still open: %s on %s, %d new in this period\n", plural(len(list), "host/target pair", "host/target pairs"), plural(len(hosts), "host", "hosts"), newGroups)
	if resolved > 0 {
		fmt.Fprintf(&b, "Already resolved or dismissed: %s (not listed)\n", plural(resolved, "pair", "pairs"))
	}
	fmt.Fprintf(&b, "Open review queue: %d\n", st.OpenReviews)
	fmt.Fprintf(&b, "Critical alerts already mailed in this period: %d\n", len(st.Immediate))
	for i, a := range st.Immediate {
		if i == digestMaxImmediate {
			fmt.Fprintf(&b, "  and %d more\n", len(st.Immediate)-digestMaxImmediate)
			break
		}
		at := a.CreatedAt
		if a.SentAt != nil {
			at = *a.SentAt
		}
		title := strings.TrimPrefix(a.Title, "[Exitward]")
		fmt.Fprintf(&b, "  - %s %s\n", at.In(loc).Format("01-02 15:04"), truncRunes(cleanText(title), 140))
	}

	if len(list) > 0 {
		b.WriteString("\nWorth a look first:\n")
		maxItems := c.Items()
		for i, g := range list {
			if i == maxItems {
				fmt.Fprintf(&b, "and %d more host/target pairs.\n", len(list)-maxItems)
				break
			}
			tag := strings.ToUpper(g.severity)
			if g.isNew {
				tag = "NEW " + tag
			}
			host := truncRunes(cleanText(g.host), 40)
			if g.protected {
				host += " (protected)"
			}
			count := "1 alert"
			if g.alerts > 1 {
				count = fmt.Sprintf("%d alerts", g.alerts)
			}
			fmt.Fprintf(&b, "%2d. %s %s -> %s %s, %s\n", i+1, tag, host, truncRunes(cleanText(g.target), 80),
				truncRunes(cleanText(strings.Join(g.ports, ",")), 40), count)
			fmt.Fprintf(&b, "    %s\n", truncRunes(cleanText(plainReasons(g)), 200))
		}
	}
	if st.ConsoleOnly > 0 {
		fmt.Fprintf(&b, "\nOnly in the Console: %s below the mail threshold (medium) with activity in this period.\n",
			plural(st.ConsoleOnly, "open finding", "open findings"))
	}
	if c.ConsoleURL != "" {
		fmt.Fprintf(&b, "\nConsole: %s\n", c.ConsoleURL)
	}
	subject := fmt.Sprintf("[Exitward] Daily digest %s: %s, %s, %s",
		dg.PeriodEnd.In(loc).Format("2006-01-02"), plural(len(items), "alert", "alerts"), plural(newGroups, "new target", "new targets"), plural(st.OpenReviews, "open review", "open reviews"))
	return DigestMessage{Subject: subject, Body: b.String(), Alerts: len(items), Groups: len(list), NewGroups: newGroups,
		OpenReviews: st.OpenReviews, ImmediateCount: len(st.Immediate), ConsoleOnly: st.ConsoleOnly}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func containsStr(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// readableSignature turns an IDS signature into plain text for a phone:
// drops the leading "SID:<n>" (shown as "(SID n)" at the end), emoji and
// pictographs, and the separators they leave behind.
func readableSignature(sig string) string {
	sid := ""
	rest := strings.TrimSpace(sig)
	if strings.HasPrefix(rest, "SID:") {
		f := strings.Fields(strings.TrimPrefix(rest, "SID:"))
		if len(f) > 0 {
			if _, err := strconv.Atoi(f[0]); err == nil {
				sid = f[0]
				rest = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(rest, "SID:"), f[0]))
			}
		}
	}
	rest = strings.Map(func(r rune) rune {
		switch {
		case r == '\u200d' || r == '\u20e3' || (r >= '\ufe00' && r <= '\ufe0f'):
			return -1 // joiners, keycaps, variation selectors
		case r >= 0x1f3fb && r <= 0x1f3ff, r >= 0x1f1e6 && r <= 0x1f1ff, r >= 0xe0020 && r <= 0xe007f:
			return -1 // skin tones, regional indicators, tag characters
		case unicode.Is(unicode.So, r) || unicode.Is(unicode.Sk, r) && r > 0x2000 || unicode.Is(unicode.Co, r):
			return ' '
		}
		return r
	}, rest)
	// Collapse the separators emoji leave behind: "- -", "()", doubled spaces.
	rest = strings.Join(strings.Fields(rest), " ")
	for {
		prev := rest
		rest = strings.ReplaceAll(rest, "- -", "-")
		rest = strings.ReplaceAll(rest, "()", "")
		rest = strings.ReplaceAll(rest, "[]", "")
		rest = strings.ReplaceAll(rest, "( ", "(")
		rest = strings.ReplaceAll(rest, " )", ")")
		rest = strings.Join(strings.Fields(rest), " ")
		if rest == prev {
			break
		}
	}
	rest = strings.Trim(rest, " -:|")
	if rest == "" {
		rest = "IDS signature"
	}
	if sid != "" {
		rest += " (SID " + sid + ")"
	}
	return rest
}
