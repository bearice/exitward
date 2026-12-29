package enrich

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/store"
	"github.com/bearice/exitward/internal/store/factory"
)

const ipRDAPBody = `{
  "objectClassName": "ip network",
  "handle": "NET-198-51-100-0-1",
  "name": "EXAMPLE-NET",
  "startAddress": "198.51.100.0",
  "endAddress": "198.51.100.255",
  "arin_originas0_originautnums": [64500, 64501, 64500],
  "entities": [
    {"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse Desk"]]]},
    {"roles": ["registrant"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Hosting\u0007 Ltd"]]]}
  ]
}`

func openSQLite(t *testing.T) store.Store {
	t.Helper()
	ctx := context.Background()
	st, err := factory.Open(ctx, config.DatabaseConfig{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "e.db"), MaxOpenConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestLookupIPParsesRDAP(t *testing.T) {
	var path atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path.Store(r.URL.Path)
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = w.Write([]byte(ipRDAPBody))
	}))
	defer srv.Close()
	e := New(config.EnrichmentConfig{Enabled: true, RDAPIPBaseURL: srv.URL + "/rdap", TimeoutSec: 2, UnsafeAllowPrivateTargets: true}, nil, nil)
	e.client = srv.Client()
	rec := e.LookupIP(context.Background(), "::ffff:198.51.100.7")
	if rec.Status != "fresh" || rec.TargetType != "raw_ip" || rec.Target != "198.51.100.7" {
		t.Fatalf("unexpected record %+v", rec)
	}
	if got := path.Load(); got != "/rdap/ip/198.51.100.7" {
		t.Fatalf("rdap path=%v", got)
	}
	if rec.Org != "Example Hosting  Ltd" {
		t.Fatalf("org=%q (registrant fn, control chars stripped)", rec.Org)
	}
	if rec.ASN != "AS64500,AS64501" {
		t.Fatalf("asn=%q", rec.ASN)
	}
	if rec.RDAPServer != srv.URL+"/rdap" {
		t.Fatalf("rdap_server=%q", rec.RDAPServer)
	}
}

func TestRDAPIPNetworkOrgFallbacks(t *testing.T) {
	n := rdapIPNetwork{Name: "FALLBACK-NET"}
	if n.org() != "FALLBACK-NET" || n.asn() != "" {
		t.Fatalf("network name fallback: org=%q asn=%q", n.org(), n.asn())
	}
	n.Entities = []rdapEntity{{Roles: []string{"administrative"}, Entities: []rdapEntity{{Roles: []string{"technical"},
		VCardArray: []json.RawMessage{json.RawMessage(`"vcard"`), json.RawMessage(`[["org",{},"text",["Nested Org","Unit"]]]`)}}}}}
	if n.org() != "Nested Org" {
		t.Fatalf("nested vcard org=%q", n.org())
	}
	n.Autnums = append(n.Autnums, struct {
		Handle      string `json:"handle"`
		StartAutnum int64  `json:"startAutnum"`
	}{Handle: "AS64511"})
	if n.asn() != "AS64511" {
		t.Fatalf("autnums handle asn=%q", n.asn())
	}
}

func TestIPBootstrapLongestPrefixAndFamilies(t *testing.T) {
	var hits sync.Map
	var srvURL string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Store(r.URL.Path, true)
		switch r.URL.Path {
		case "/ipv4.json":
			_, _ = w.Write([]byte(`{"services":[[["198.0.0.0/8"],["http://insecure.example/","` + srvURL + `/wide/"]],
				[["198.51.100.0/24"],["` + srvURL + `/narrow/"]]]}`))
		case "/ipv6.json":
			_, _ = w.Write([]byte(`{"services":[[["2001:db8::/32"],["` + srvURL + `/v6/"]]]}`))
		default:
			_, _ = w.Write([]byte(`{"name":"N"}`))
		}
	}))
	defer srv.Close()
	srvURL = srv.URL
	e := New(config.EnrichmentConfig{Enabled: true, RDAPIPv4BootstrapURL: srv.URL + "/ipv4.json", RDAPIPv6BootstrapURL: srv.URL + "/ipv6.json",
		TimeoutSec: 2, UnsafeAllowPrivateTargets: true}, nil, nil)
	e.client = srv.Client()
	for ip, want := range map[string]string{
		"198.51.100.9": srv.URL + "/narrow/",
		"198.18.0.1":   srv.URL + "/wide/",
		"2001:db8::9":  srv.URL + "/v6/",
	} {
		rec := e.LookupIP(context.Background(), ip)
		if rec.Status != "fresh" || rec.RDAPServer != want {
			t.Fatalf("%s: %+v (want server %s)", ip, rec, want)
		}
	}
	if _, ok := hits.Load("/narrow/ip/198.51.100.9"); !ok {
		t.Fatal("longest-prefix service not queried")
	}
	if rec := e.LookupIP(context.Background(), "203.0.113.9"); rec.Status != "unavailable" || !strings.Contains(rec.LastError, "no RDAP service") {
		t.Fatalf("uncovered prefix: %+v", rec)
	}
}

func TestLookupIPRefusesNonPublicTargets(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(ipRDAPBody))
	}))
	defer srv.Close()
	e := New(config.EnrichmentConfig{Enabled: true, RDAPIPBaseURL: srv.URL, TimeoutSec: 2, QueueSize: 64}, nil, nil)
	for _, ip := range []string{
		"127.0.0.1", "::1", "10.0.0.1", "172.16.5.4", "192.168.1.1", "169.254.169.254", "100.64.0.1",
		"fd00::1", "fe80::1", "192.0.2.1", "198.51.100.1", "203.0.113.1", "2001:db8::1", "::ffff:127.0.0.1",
		"64:ff9b::a00:1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "not-an-ip",
	} {
		rec := e.LookupIP(context.Background(), ip)
		if rec.Status != "unavailable" || rec.ExpiresAt.IsZero() {
			t.Fatalf("%s: expected negative record, got %+v", ip, rec)
		}
		if ip != "not-an-ip" && !strings.Contains(rec.LastError, "SSRF guard") {
			t.Fatalf("%s: last_error=%q", ip, rec.LastError)
		}
		if e.Enqueue("raw_ip", ip, false) {
			t.Fatalf("%s: non-public raw_ip accepted into the queue", ip)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("SSRF guard leaked %d requests", hits.Load())
	}
	// Even a public target cannot be fetched from a loopback RDAP server.
	rec := e.LookupIP(context.Background(), "1.1.1.1")
	if rec.Status != "unavailable" || !strings.Contains(rec.LastError, "SSRF guard") || hits.Load() != 0 {
		t.Fatalf("loopback RDAP server not blocked: %+v", rec)
	}
	if !e.Enqueue("raw_ip", "2606:4700:4700::1111", false) || e.Enqueue("domain", "198.51.100.1", false) {
		t.Fatal("public IPv6 must be queued; IP literals are not domain targets")
	}
}

func TestIPNegativeCacheCooldownAndSingleFlight(t *testing.T) {
	st := openSQLite(t)
	var hits atomic.Int32
	fail := atomic.Bool{}
	fail.Store(true)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if fail.Load() {
			http.Error(w, "boom", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(ipRDAPBody))
	}))
	defer srv.Close()
	var mu sync.Mutex
	var delivered []*store.EnrichmentRecord
	e := New(config.EnrichmentConfig{Enabled: true, RDAPIPBaseURL: srv.URL, TimeoutSec: 2, NegativeTTLSec: 60, ForceCooldownSec: 300,
		QueueSize: 8, UnsafeAllowPrivateTargets: true}, st, func(_ context.Context, _ string, rec *store.EnrichmentRecord) {
		mu.Lock()
		delivered = append(delivered, rec)
		mu.Unlock()
	})
	e.client = srv.Client()
	now := time.Now().UTC()
	e.now = func() time.Time { return now }
	ctx := context.Background()

	e.process(ctx, job{targetType: "raw_ip", target: "198.51.100.7"})
	cached, err := st.GetEnrichment(ctx, "raw_ip", "198.51.100.7")
	if err != nil || cached.Status != "unavailable" || !strings.Contains(cached.LastError, "502") {
		t.Fatalf("negative result not cached: %+v err=%v", cached, err)
	}
	// Negative cache: no second request inside negative_ttl.
	fail.Store(false)
	e.process(ctx, job{targetType: "raw_ip", target: "198.51.100.7"})
	if hits.Load() != 1 || len(delivered) != 2 || delivered[1].Status != "unavailable" {
		t.Fatalf("negative cache bypassed: hits=%d delivered=%d", hits.Load(), len(delivered))
	}
	// Forced refresh bypasses the cache once, then is rate limited per IP.
	if !e.Enqueue("raw_ip", "198.51.100.7", true) {
		t.Fatal("first forced refresh rejected")
	}
	if e.Enqueue("raw_ip", "::ffff:198.51.100.7", true) {
		t.Fatal("forced refresh of the same IP must hit the cooldown")
	}
	e.process(ctx, <-e.queue)
	cached, _ = st.GetEnrichment(ctx, "raw_ip", "198.51.100.7")
	if hits.Load() != 2 || cached.Status != "fresh" || cached.ASN != "AS64500,AS64501" || cached.Org == "" {
		t.Fatalf("forced refresh: hits=%d %+v", hits.Load(), cached)
	}
	// Cooldown expires.
	now = now.Add(301 * time.Second)
	if !e.Enqueue("raw_ip", "198.51.100.7", true) {
		t.Fatal("forced refresh still blocked after cooldown")
	}
	<-e.queue

	// Single-flight: a concurrent request for the same IP joins the in-flight lookup.
	e.mu.Lock()
	e.inflight["raw_ip|198.51.100.8"] = []string{"198.51.100.8"}
	e.mu.Unlock()
	e.process(ctx, job{targetType: "raw_ip", target: "198.51.100.8", force: true})
	e.mu.Lock()
	waiters := e.inflight["raw_ip|198.51.100.8"]
	e.mu.Unlock()
	if len(waiters) != 2 || hits.Load() != 2 {
		t.Fatalf("single-flight joined=%v hits=%d", waiters, hits.Load())
	}
}
