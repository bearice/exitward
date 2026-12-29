package enrich

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
)

func TestLookupDomainParsesRDAP(t *testing.T) {
	reg := time.Now().UTC().Add(-5 * 24 * time.Hour).Format(time.RFC3339)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/domain/example.org") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = w.Write([]byte(`{"events":[{"eventAction":"registration","eventDate":"` + reg + `"}],
			"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Example Registrar"]]]}]}`))
	}))
	defer srv.Close()
	e := New(config.EnrichmentConfig{Enabled: true, RDAPBaseURL: srv.URL, TimeoutSec: 2, UnsafeAllowPrivateTargets: true}, nil, nil)
	e.client = srv.Client() // trust the test CA
	rec := e.LookupDomain(context.Background(), "example.org")
	if rec.Status != "fresh" || rec.DomainAgeDays == nil || *rec.DomainAgeDays != 5 {
		t.Fatalf("unexpected record %+v", rec)
	}
	if rec.Registrar != "Example Registrar" {
		t.Fatalf("registrar=%q", rec.Registrar)
	}
}

func TestLookupDomainCapsResponse(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 4096)))
	}))
	defer srv.Close()
	e := New(config.EnrichmentConfig{Enabled: true, RDAPBaseURL: srv.URL, TimeoutSec: 2, MaxResponseBytes: 1024, UnsafeAllowPrivateTargets: true}, nil, nil)
	e.client = srv.Client()
	rec := e.LookupDomain(context.Background(), "example.org")
	if rec.Status != "unavailable" || !strings.Contains(rec.LastError, "exceeds") {
		t.Fatalf("oversized response not capped: %+v", rec)
	}
}

func TestEnqueueRateLimitsForcedRefresh(t *testing.T) {
	e := New(config.EnrichmentConfig{Enabled: true, QueueSize: 4}, nil, nil)
	if !e.Enqueue("domain", "a.example.org", true) {
		t.Fatal("first forced enqueue rejected")
	}
	if e.Enqueue("domain", "b.example.org", true) {
		t.Fatal("forced re-enrichment of the same registrable domain must be rate limited")
	}
	if e.Enqueue("raw_ip", "203.0.113.1", false) {
		t.Fatal("documentation-range (non-public) raw IPs must never be enriched")
	}
}
