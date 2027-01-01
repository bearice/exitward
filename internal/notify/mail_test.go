package notify

import (
	"bufio"
	"context"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/store"
)

func parseMsg(t *testing.T, raw []byte) (*mail.Message, string) {
	t.Helper()
	m, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatalf("parse message: %v\n%s", err, raw)
	}
	if m.Header.Get("Content-Transfer-Encoding") != "quoted-printable" {
		t.Fatalf("want quoted-printable body, headers %v", m.Header)
	}
	body, err := io.ReadAll(quotedprintable.NewReader(m.Body))
	if err != nil {
		t.Fatal(err)
	}
	return m, strings.ReplaceAll(string(body), "\r\n", "\n")
}

func TestBuildMessageHeaders(t *testing.T) {
	now := time.Date(2027, 1, 2, 9, 0, 0, 0, time.FixedZone("JST", 9*3600))
	evil := "[Exitward][HIGH] host\r\nBcc: victim@example.org\r\n\r\nInjected -> müller.example (raw_ip)\x00\x1b[31m"
	raw, err := buildMessage("Exitward <alerts@example.net>", []string{"ops@example.net\r\nBcc: x@example.org"}, evil,
		"line1\r\nBcc: body@example.org\n.\nend \x00 ok\n"+strings.Repeat("x", 300), "alert-01ABC/../x", now)
	if err != nil {
		t.Fatal(err)
	}
	m, body := parseMsg(t, raw)
	for k := range m.Header {
		switch k {
		case "From", "To", "Subject", "Date", "Message-Id", "Mime-Version", "Content-Type", "Content-Transfer-Encoding":
		default:
			t.Fatalf("unexpected header %q (injection?)", k)
		}
	}
	if m.Header.Get("Bcc") != "" {
		t.Fatal("Bcc injected")
	}
	if to := m.Header.Get("To"); strings.Contains(to, "\n") || !strings.HasPrefix(to, "ops@example.net") {
		t.Fatalf("To %q", to)
	}
	subj, err := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(subj, "\r\n\x00\x1b") || !strings.Contains(subj, "müller.example") || !strings.Contains(subj, "Bcc: victim@example.org") {
		t.Fatalf("subject %q", subj)
	}
	if d, err := m.Header.Date(); err != nil || !d.Equal(now) {
		t.Fatalf("Date %q: %v", m.Header.Get("Date"), err)
	}
	if id := m.Header.Get("Message-Id"); id != "<alert-01ABC-..-x@example.net>" {
		t.Fatalf("Message-ID %q", id)
	}
	if ct := m.Header.Get("Content-Type"); ct != "text/plain; charset=UTF-8" {
		t.Fatalf("Content-Type %q", ct)
	}
	if strings.ContainsAny(body, "\x00\r") && strings.Contains(strings.ReplaceAll(body, "\r\n", "\n"), "\r") {
		t.Fatalf("control characters in body %q", body)
	}
	if !strings.Contains(body, "line1") || !strings.Contains(body, "end   ok") {
		t.Fatalf("body %q", body)
	}
	for _, l := range strings.Split(string(raw), "\r\n") {
		if len(l) > 998 {
			t.Fatalf("line longer than 998 octets")
		}
	}
	// A long subject is capped.
	raw, _ = buildMessage("a@b.c", []string{"d@e.f"}, strings.Repeat("ä", 500), "x", "id", now)
	m, _ = parseMsg(t, raw)
	subj, _ = new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	if n := len([]rune(subj)); n > maxSubjectRunes {
		t.Fatalf("subject %d runes", n)
	}
	if messageIDDomain("no-address") != "exitward.invalid" {
		t.Fatal("fallback Message-ID domain")
	}
}

// fakeSMTP accepts one message and returns its DATA.
func fakeSMTP(t *testing.T) (string, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	out := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		w := func(s string) { _, _ = io.WriteString(c, s+"\r\n") }
		w("220 fake ESMTP")
		var data strings.Builder
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if line == ".\r\n" {
					inData = false
					out <- data.String()
					w("250 queued")
					continue
				}
				data.WriteString(line)
				continue
			}
			switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
			case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
				w("250 fake")
			case strings.HasPrefix(cmd, "DATA"):
				inData = true
				w("354 go ahead")
			case strings.HasPrefix(cmd, "QUIT"):
				w("221 bye")
				return
			default:
				w("250 ok")
			}
		}
	}()
	return ln.Addr().String(), out
}

func TestSendMailEndToEnd(t *testing.T) {
	addr, got := fakeSMTP(t)
	host, portStr, _ := net.SplitHostPort(addr)
	var port int
	for _, c := range portStr {
		port = port*10 + int(c-'0')
	}
	d := NewDispatcher(nil, config.NotificationsConfig{SMTP: config.SMTPConfig{Enabled: true, Host: host, Port: port,
		From: "exitward@home.example", To: []string{"owner@home.example"}}})
	err := d.sendSMTP(context.Background(), store.AlertOutboxRecord{ID: "a1", Title: "[Exitward][CRITICAL] cam -> 1.2.3.4 (raw_ip)",
		Body: "Network: home\n.leading dot line\nHost: cam\n"})
	if err != nil {
		t.Fatal(err)
	}
	raw := <-got
	// Undo SMTP dot-stuffing as a receiver would.
	raw = strings.ReplaceAll(raw, "\r\n..", "\r\n.")
	m, body := parseMsg(t, []byte(raw))
	if m.Header.Get("Date") == "" || m.Header.Get("Message-Id") != "<alert-a1@home.example>" {
		t.Fatalf("headers %v", m.Header)
	}
	if !strings.Contains(body, "\n.leading dot line\n") {
		t.Fatalf("body %q", body)
	}
}

func TestDigestPeriodFor(t *testing.T) {
	c := config.DigestConfig{Enabled: true, Time: "09:00", Timezone: "Asia/Tokyo"}
	cases := []struct {
		now, key, end string
	}{
		{"2027-01-01T23:59:00Z", "2027-01-01", "2027-01-01T00:00:00Z"},
		{"2027-01-02T00:00:00Z", "2027-01-02", "2027-01-02T00:00:00Z"},
		{"2027-01-02T14:00:00Z", "2027-01-02", "2027-01-02T00:00:00Z"},
	}
	for _, tc := range cases {
		now, _ := time.Parse(time.RFC3339, tc.now)
		key, end := DigestPeriodFor(c, now)
		if key != tc.key || end.Format(time.RFC3339) != tc.end {
			t.Errorf("DigestPeriodFor(%s) = %s %s, want %s %s", tc.now, key, end.Format(time.RFC3339), tc.key, tc.end)
		}
	}
	// Default UTC 09:00.
	now, _ := time.Parse(time.RFC3339, "2027-01-02T08:00:00Z")
	if key, end := DigestPeriodFor(config.DigestConfig{}, now); key != "2027-01-01" || end.Hour() != 9 {
		t.Fatalf("default: %s %s", key, end)
	}
	if digestBackoff(0) != 15*time.Second || digestBackoff(10) != DigestMaxBackoff {
		t.Fatal("digest backoff")
	}
}

func TestRenderDigest(t *testing.T) {
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	end := start.Add(24 * time.Hour)
	dg := store.AlertDigestRecord{ID: "d1", PeriodStart: start, PeriodEnd: end}
	item := func(host, target string, sev string, risk int, reasons, evidence, status string, created time.Time) store.DigestItem {
		return store.DigestItem{NetworkID: "n", HostID: host, HostName: host, Target: target, Proto: "tcp", Port: 443, Severity: sev, Risk: risk,
			ReasonsJSON: reasons, EvidenceJSON: evidence, ReviewStatus: status, ReviewCreatedAt: created, CreatedAt: created}
	}
	old := start.Add(-48 * time.Hour)
	items := []store.DigestItem{
		item("laptop", "198.51.100.1", "high", 75, `["raw_ip"]`, `{}`, "needs_human", old),
		item("phone\r\nBcc: x@y", "evil.example", "high", 80, `["ids_alert"]`, `{"signature":"SID:1 ET MALWARE\nInjected"}`, "needs_human", start.Add(time.Hour)),
		item("phone\r\nBcc: x@y", "evil.example", "high", 80, `["ids_alert"]`, `{}`, "needs_human", start.Add(2*time.Hour)),
		item("tv", "203.0.113.9", "medium", 60, `["raw_ip"]`, `{"dns_stale_name":"api.tv.example"}`, "suppressed", start.Add(time.Hour)),
	}
	for i := 0; i < 20; i++ {
		items = append(items, item("bulk", "192.0.2."+string(rune('a'+i)), "high", 70, `["raw_ip"]`, `{}`, "needs_human", start.Add(3*time.Hour)))
	}
	crit := store.AlertOutboxRecord{Title: "[Exitward][CRITICAL] cam -> 1.2.3.4 (raw_ip)", CreatedAt: start.Add(5 * time.Hour)}
	m := RenderDigest(config.DigestConfig{Timezone: "Asia/Tokyo", MaxItems: 5, ConsoleURL: "https://egress.example/"}, dg, items,
		store.DigestStats{OpenReviews: 62, Immediate: []store.AlertOutboxRecord{crit}})
	t.Log("\n" + m.Subject + "\n\n" + m.Body)
	if m.Subject != "[Exitward] Daily digest 2027-01-02: 24 alerts, 21 new targets, 62 open reviews" {
		t.Fatalf("subject %q", m.Subject)
	}
	for _, want := range []string{
		"2027-01-01 09:00 to 2027-01-02 09:00 (Asia/Tokyo)",
		"Alerts held for this digest: 24 (23 high, 1 medium)",
		"Still open: 22 host/target pairs on 3 hosts, 21 new in this period",
		"Already resolved or dismissed: 1 pair (not listed)",
		"Open review queue: 62",
		"Critical alerts already mailed in this period: 1",
		"CRITICAL] cam -> 1.2.3.4",
		" 1. NEW HIGH phone  Bcc: x@y -> evil.example tcp/443, 2 alerts",
		"IDS: SID:1 ET MALWARE Injected",
		"and 17 more host/target pairs.",
		"Console: https://egress.example/",
	} {
		if !strings.Contains(m.Body, want) {
			t.Errorf("digest body lacks %q", want)
		}
	}
	for _, l := range strings.Split(m.Body, "\n") {
		if strings.HasPrefix(l, "Bcc") || strings.HasPrefix(l, "Injected") || strings.Contains(l, "\r") {
			t.Fatalf("traffic value broke a line: %q", l)
		}
	}
	if strings.Contains(m.Body, "laptop") && strings.Index(m.Body, "laptop") < strings.Index(m.Body, "evil.example") {
		t.Fatal("new targets must come first")
	}
}
