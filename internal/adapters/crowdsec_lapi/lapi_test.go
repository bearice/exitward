package crowdseclapi_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	crowdseclapi "github.com/bearice/exitward/internal/adapters/crowdsec_lapi"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/store"
	"github.com/bearice/exitward/internal/store/factory"
)

func openStore(t *testing.T) store.Store {
	t.Helper()
	ctx := context.Background()
	st, err := factory.Open(ctx, config.DatabaseConfig{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "lapi.db"), MaxOpenConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func baseCfg(url string) config.CrowdSecLAPIConfig {
	return config.CrowdSecLAPIConfig{Enabled: true, NetworkID: "net-a", URL: url, APIKey: "k", TimeoutSec: 2}
}

func TestProvenance(t *testing.T) {
	cases := []struct {
		origin, scenario string
		want             bool
	}{
		{"exitward", "", true},
		{"Exitward", "crowdsecurity/ssh-bf", true},
		{"cscli", "exitward/raw_ip", true},
		{"crowdsec", "Exitward-beacon", true},
		{"crowdsec", "crowdsecurity/exitward-lookalike", false},
		{"CAPI", "crowdsecurity/http-probing", false},
		{"lists", "", false},
	}
	for _, c := range cases {
		if got := crowdseclapi.IsExitwardProvenance(c.origin, c.scenario); got != c.want {
			t.Errorf("IsExitwardProvenance(%q,%q) = %v, want %v", c.origin, c.scenario, got, c.want)
		}
	}
}

func TestConvert(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	rec, ok, loop := crowdseclapi.Convert(crowdseclapi.Decision{ID: 42, Origin: "CAPI", Type: "Ban", Scope: "Range", Value: "198.51.100.17/24", Duration: "3h59m30.5s", Scenario: "crowdsecurity/http-probing"}, now)
	if !ok || loop {
		t.Fatalf("convert range: ok=%v loop=%v", ok, loop)
	}
	if rec.DecisionID != "42" || rec.Scope != "range" || rec.Value != "198.51.100.0/24" || rec.DecisionType != "ban" {
		t.Fatalf("unexpected record %+v", rec)
	}
	if want := now.Add(3*time.Hour + 59*time.Minute + 30*time.Second + 500*time.Millisecond); !rec.ExpiresAt.Equal(want) {
		t.Fatalf("expires %v, want %v", rec.ExpiresAt, want)
	}
	if rec, ok, _ := crowdseclapi.Convert(crowdseclapi.Decision{UUID: "u-1", Scope: "ip", Value: "2001:DB8::0001", Duration: "1h"}, now); !ok || rec.DecisionID != "u-1" || rec.Value != "2001:db8::1" {
		t.Fatalf("uuid fallback / ipv6 canonicalization failed: %+v ok=%v", rec, ok)
	}
	for _, d := range []crowdseclapi.Decision{
		{ID: 1, Scope: "Ip", Value: "not-an-ip", Duration: "1h"},
		{ID: 1, Scope: "Range", Value: "203.0.113.0/33", Duration: "1h"},
		{ID: 1, Scope: "AS", Value: "64496", Duration: "1h"},
		{ID: 1, Scope: "Ip", Value: "203.0.113.5", Duration: "-1m"},
		{ID: 1, Scope: "Ip", Value: "203.0.113.5", Duration: "soon"},
		{Scope: "Ip", Value: "203.0.113.5", Duration: "1h"},
	} {
		if _, ok, _ := crowdseclapi.Convert(d, now); ok {
			t.Errorf("Convert(%+v) should be rejected", d)
		}
	}
	if _, ok, loop := crowdseclapi.Convert(crowdseclapi.Decision{ID: 9, Origin: "exitward", Scope: "Ip", Value: "203.0.113.9", Duration: "1h"}, now); ok || !loop {
		t.Fatal("exitward-origin decision must be flagged as loop")
	}
}

func TestNewValidation(t *testing.T) {
	st := openStore(t)
	for _, cfg := range []config.CrowdSecLAPIConfig{
		{NetworkID: "n", URL: "http://127.0.0.1:8080"},                                       // no key
		{NetworkID: "n", URL: "ftp://127.0.0.1", APIKey: "k"},                                // bad scheme
		{NetworkID: "", URL: "http://127.0.0.1:8080", APIKey: "k"},                           // no network
		{NetworkID: "n", URL: "http://127.0.0.1:8080", APIKeyEnv: "EXITWARD_TEST_UNSET_KEY"}, // env unset
	} {
		if _, err := crowdseclapi.New(cfg, st); err == nil {
			t.Errorf("New(%+v) should fail", cfg)
		}
	}
	t.Setenv("EXITWARD_TEST_LAPI_KEY", "from-env")
	var gotKey atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey.Store(r.Header.Get("X-Api-Key"))
		if r.URL.Path != "/prefix/v1/decisions/stream" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"new":null,"deleted":null}`))
	}))
	defer srv.Close()
	cfg := baseCfg(srv.URL + "/prefix/")
	cfg.APIKey, cfg.APIKeyEnv = "from-yaml", "EXITWARD_TEST_LAPI_KEY"
	p, err := crowdseclapi.New(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.PollOnce(context.Background()); err != nil {
		t.Fatalf("poll with path prefix and null lists: %v", err)
	}
	if gotKey.Load() != "from-env" {
		t.Fatalf("api_key_env must take precedence, server saw %v", gotKey.Load())
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	st := openStore(t)
	var leaked atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "" {
			leaked.Add(1)
		}
		_, _ = w.Write([]byte(`{"new":[]}`))
	}))
	defer target.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/v1/decisions/stream", http.StatusFound)
	}))
	defer src.Close()
	p, err := crowdseclapi.New(baseCfg(src.URL), st)
	if err != nil {
		t.Fatal(err)
	}
	err = p.PollOnce(context.Background())
	if err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("redirect must surface as an error, got %v", err)
	}
	if leaked.Load() != 0 {
		t.Fatal("api key leaked to redirect target")
	}
}

func TestResponseSizeCapAndTimeout(t *testing.T) {
	st := openStore(t)
	big := `{"new":[` + strings.Repeat(`{"id":1,"scope":"Ip","value":"203.0.113.1","duration":"1h"},`, 200) + `{"id":2}],"deleted":null}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("startup") == "" {
			http.Error(w, "missing startup", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(big))
	}))
	defer srv.Close()
	cfg := baseCfg(srv.URL)
	cfg.MaxResponseBytes = int64(len(big) - 1)
	p, err := crowdseclapi.New(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.PollOnce(context.Background()); !errors.Is(err, crowdseclapi.ErrResponseTooLarge) {
		t.Fatalf("want ErrResponseTooLarge, got %v", err)
	}
	cfg.MaxResponseBytes = int64(len(big))
	p, _ = crowdseclapi.New(cfg, st)
	if err := p.PollOnce(context.Background()); err != nil {
		t.Fatalf("body exactly at the cap must be accepted: %v", err)
	}

	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	defer slow.Close()
	cfg = baseCfg(slow.URL)
	cfg.TimeoutSec = 1
	p, _ = crowdseclapi.New(cfg, st)
	start := time.Now()
	if err := p.PollOnce(context.Background()); err == nil {
		t.Fatal("slow LAPI must time out")
	}
	if time.Since(start) > 2500*time.Millisecond {
		t.Fatalf("timeout not enforced: %v", time.Since(start))
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"new": [`))
	}))
	defer bad.Close()
	p, _ = crowdseclapi.New(baseCfg(bad.URL), st)
	if err := p.PollOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "decode") {
		t.Fatalf("truncated JSON must fail decoding, got %v", err)
	}
}

func TestRunStopsOnCancel(t *testing.T) {
	st := openStore(t)
	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		polls.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	p, _ := crowdseclapi.New(baseCfg(srv.URL), st)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx, nil); close(done) }()
	deadline := time.Now().Add(2 * time.Second)
	for polls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
	if polls.Load() != 1 {
		t.Fatalf("expected one immediate poll, got %d", polls.Load())
	}
}
