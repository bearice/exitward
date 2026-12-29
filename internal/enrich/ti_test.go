package enrich

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/store"
)

const feedBody = `# example threat-intel feed
bad.example.org            # exact + subdomains
*.wild.example.net
.dot.example.com
0.0.0.0 hosts-style.example.org
198.51.100.0/24
2001:db8:bad::/48
203.0.113.66
::ffff:192.0.2.0/120
org                         # single-label indicators are refused
not a valid line !!!
`

func writeFeed(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func kinds(ms []TIMatch) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.Kind+":"+m.Indicator)
	}
	return out
}

func TestTIMatcherDomainsAndCIDRs(t *testing.T) {
	p := writeFeed(t, t.TempDir(), "feed.txt", feedBody)
	m := NewTIMatcher([]string{p}, 0, time.Hour)
	if m.Size() != 8 {
		t.Fatalf("size=%d errors=%v", m.Size(), m.Errors())
	}
	cases := map[string][]string{
		"bad.example.org":           {"domain:bad.example.org"},
		"BAD.Example.ORG.":          {"domain:bad.example.org"},
		"x.y.bad.example.org":       {"domain_suffix:bad.example.org"},
		"notbad.example.org":        nil, // strict label boundary
		"example.org":               nil,
		"wild.example.net":          nil, // "*." matches subdomains only
		"a.wild.example.net":        {"domain_suffix:wild.example.net"},
		"dot.example.com":           nil,
		"z.dot.example.com":         {"domain_suffix:dot.example.com"},
		"hosts-style.example.org":   {"domain:hosts-style.example.org"},
		"198.51.100.42":             {"cidr:198.51.100.0/24"},
		"::ffff:198.51.100.42":      {"cidr:198.51.100.0/24"},
		"198.51.101.1":              nil,
		"203.0.113.66":              {"ip:203.0.113.66"},
		"203.0.113.67":              nil,
		"2001:db8:bad:1::5":         {"cidr:2001:db8:bad::/48"},
		"2001:db8:bae::5":           nil,
		"192.0.2.7":                 {"cidr:192.0.2.0/24"},
		"anything.org":              nil,
		"bad.example.org.attacker.": nil,
	}
	for target, want := range cases {
		got := kinds(m.Match("", target)) // IP literals are detected regardless of target type
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("Match(%q)=%v want %v", target, got, want)
		}
	}
	if m.Match("domain", "bad.example.org")[0].Feed != "feed.txt" {
		t.Fatal("feed must be reported by base name only")
	}
	if js := m.MatchJSON("domain", "clean.example"); js != "[]" {
		t.Fatalf("no-match json=%q", js)
	}
	var nilM *TIMatcher
	if nilM.Match("domain", "bad.example.org") != nil || nilM.Size() != 0 || NewTIMatcher(nil, 0, 0) != nil {
		t.Fatal("disabled matcher must match nothing")
	}
}

func TestTIMatcherSizeCapAndReload(t *testing.T) {
	dir := t.TempDir()
	body := "first.example.org\n"
	p := writeFeed(t, dir, "f.txt", body)
	// Exactly at the cap loads; limit+1 is rejected.
	m := NewTIMatcher([]string{p}, int64(len(body)), time.Hour)
	if m.Size() != 1 || len(m.Errors()) != 0 {
		t.Fatalf("at-cap feed rejected: %v", m.Errors())
	}
	now := time.Now()
	m.now = func() time.Time { return now }

	// Oversized rewrite: rejected, previous contents stay active.
	big := body + "second.example.org\n"
	if err := os.WriteFile(p, []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(p, now.Add(time.Minute), now.Add(time.Minute))
	if len(m.Match("domain", "second.example.org")) != 0 {
		t.Fatal("reloaded before the poll interval")
	}
	now = now.Add(2 * time.Hour)
	if len(m.Match("domain", "first.example.org")) != 1 || len(m.Match("domain", "second.example.org")) != 0 {
		t.Fatal("oversized feed must keep the previous indicators")
	}
	if errs := m.Errors(); !strings.Contains(errs["f.txt"], "exceeds") {
		t.Fatalf("errors=%v", errs)
	}

	// A valid change (new mtime/size) is picked up on the next poll.
	if err := os.WriteFile(p, []byte("third.example.org\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(p, now.Add(time.Hour), now.Add(time.Hour))
	now = now.Add(2 * time.Hour)
	if len(m.Match("domain", "third.example.org")) != 1 || len(m.Match("domain", "first.example.org")) != 0 {
		t.Fatalf("feed not reloaded: size=%d errs=%v", m.Size(), m.Errors())
	}
	// A missing feed is reported but keeps the last good contents.
	_ = os.Remove(p)
	now = now.Add(2 * time.Hour)
	if len(m.Match("domain", "third.example.org")) != 1 || !strings.Contains(m.Errors()["f.txt"], "stat") {
		t.Fatalf("missing feed handling: errs=%v", m.Errors())
	}
}

func TestEnricherDeliversTargetSpecificTIMatches(t *testing.T) {
	st := openSQLite(t)
	feed := writeFeed(t, t.TempDir(), "ti.txt", "evil.example.org\n198.51.100.0/24\n")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv.Close()
	got := map[string]*store.EnrichmentRecord{}
	e := New(config.EnrichmentConfig{Enabled: true, RDAPBaseURL: srv.URL, RDAPIPBaseURL: srv.URL, TimeoutSec: 2, TIFeeds: []string{feed},
		UnsafeAllowPrivateTargets: true}, st, func(_ context.Context, target string, rec *store.EnrichmentRecord) { got[target] = rec })
	e.client = srv.Client()
	ctx := context.Background()

	e.process(ctx, job{targetType: "domain", target: "a.evil.example.org"})
	e.process(ctx, job{targetType: "domain", target: "benign.example.org"})
	rec := got["a.evil.example.org"]
	if rec == nil || rec.Status != "unavailable" || !strings.Contains(rec.TIMatchesJSON, `"domain_suffix"`) {
		t.Fatalf("TI must match even when RDAP fails: %+v", rec)
	}
	if got["benign.example.org"].TIMatchesJSON != "[]" {
		t.Fatalf("cache hit leaked another target's TI matches: %+v", got["benign.example.org"])
	}
	if row, err := st.GetEnrichment(ctx, "domain", "a.evil.example.org"); err != nil || !strings.Contains(row.TIMatchesJSON, "evil.example.org") {
		t.Fatalf("target-specific TI row not persisted: %+v err=%v", row, err)
	}
	if row, err := st.GetEnrichment(ctx, "domain", "example.org"); err != nil || row.TIMatchesJSON != "[]" {
		t.Fatalf("registrable cache row: %+v err=%v", row, err)
	}

	// Removing the indicator clears the target-specific row on the next delivery.
	if err := os.WriteFile(feed, []byte("198.51.100.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(feed, time.Now().Add(time.Hour), time.Now().Add(time.Hour))
	e.ti.refresh(true)
	e.process(ctx, job{targetType: "domain", target: "a.evil.example.org"})
	if got["a.evil.example.org"].TIMatchesJSON != "[]" {
		t.Fatalf("stale TI match delivered: %+v", got["a.evil.example.org"])
	}
	if row, err := st.GetEnrichment(ctx, "domain", "a.evil.example.org"); err != nil || row.TIMatchesJSON != "[]" {
		t.Fatalf("stale target-specific TI row kept: %+v err=%v", row, err)
	}

	e.process(ctx, job{targetType: "raw_ip", target: "198.51.100.20"})
	if row, err := st.GetEnrichment(ctx, "raw_ip", "198.51.100.20"); err != nil || !strings.Contains(row.TIMatchesJSON, "198.51.100.0/24") {
		t.Fatalf("raw_ip TI row: %+v err=%v", row, err)
	}
}

// TestTIOversizedLineDoesNotTruncateFeed covers M9: an over-64-KiB record is
// skipped and reported without discarding the indicators after it.
func TestTIOversizedLineDoesNotTruncateFeed(t *testing.T) {
	p := filepath.Join(t.TempDir(), "feed")
	body := "a.example.org\n#" + strings.Repeat("a", 65536) + "\nb.example.org\r\nc.example.org"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	m := NewTIMatcher([]string{p}, 1<<20, time.Minute)
	if m.Size() != 3 {
		t.Fatalf("size = %d, want 3", m.Size())
	}
	for _, d := range []string{"a.example.org", "b.example.org", "c.example.org"} {
		if len(m.Match("domain", d)) != 1 {
			t.Fatalf("%s not matched", d)
		}
	}
	errs := m.Errors()
	if !strings.Contains(errs["feed"], "skipped 1 line") {
		t.Fatalf("oversized line not reported: %v", errs)
	}
}
