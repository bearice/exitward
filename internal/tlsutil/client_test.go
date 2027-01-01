package tlsutil

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
)

func configTLS(caFile, serverName string) config.AgentTLSConfig {
	return config.AgentTLSConfig{CAFile: caFile, ServerName: serverName}
}

// tlsServer starts a live HTTPS server backed by a CertReloader and returns
// its address and the cert/key paths it watches.
func tlsServer(t *testing.T, l testLeaf, h http.Handler) (addr string, certPath, keyPath string) {
	t.Helper()
	dir := t.TempDir()
	certPath = writeFile(t, dir, "fullchain.pem", l.certPEM)
	keyPath = writeFile(t, dir, "key.pem", l.keyPEM)
	r, err := NewCertReloader(certPath, keyPath, 20*time.Millisecond, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	// Not httptest.StartTLS: it adds its own certificate, which Go prefers
	// over GetCertificate for clients that send no SNI (IP addresses).
	return serveTLSHandler(t, r, h), certPath, keyPath
}

func get(c *ServerClient, url string) error {
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		return errors.New(resp.Status)
	}
	return nil
}

func TestServerClientVerifiesWithCAFile(t *testing.T) {
	ca, other := newTestCA(t, "ca"), newTestCA(t, "other")
	addr, _, _ := tlsServer(t, ca.leaf(t, time.Time{}, time.Time{}), nil)
	dir := t.TempDir()
	good, err := NewServerClient("https://"+addr, configTLS(writeFile(t, dir, "ca.pem", ca.certPEM), ""), 5*time.Second, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := get(good, "https://"+addr+"/"); err != nil {
		t.Fatalf("trusted CA: %v", err)
	}
	bad, err := NewServerClient("https://"+addr, configTLS(writeFile(t, dir, "other.pem", other.certPEM), ""), 5*time.Second, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := get(bad, "https://"+addr+"/"); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("untrusted CA: err = %v, want certificate error", err)
	}
	// No ca_file: system roots only, so a private CA is refused (there is
	// no skip-verify path).
	sys, err := NewServerClient("https://"+addr, configTLS("", ""), 5*time.Second, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := get(sys, "https://"+addr+"/"); err == nil {
		t.Fatal("system roots accepted a private-CA certificate")
	}
}

func TestServerClientRejectsBadCAFileAtStartup(t *testing.T) {
	ca := newTestCA(t, "ca")
	dir := t.TempDir()
	for name, data := range map[string][]byte{
		"empty":     nil,
		"garbage":   []byte("hello"),
		"truncated": append(append([]byte{}, ca.certPEM...), []byte("-----BEGIN CERTIFICATE-----\nMIIB")...),
		"key block": []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
	} {
		if _, err := NewServerClient("https://127.0.0.1:1", configTLS(writeFile(t, dir, name+".pem", data), ""), time.Second, quietLogger()); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if _, err := NewServerClient("https://127.0.0.1:1", configTLS(dir+"/absent.pem", ""), time.Second, quietLogger()); err == nil {
		t.Error("missing ca_file: expected error")
	}
}

func TestServerClientServerNameOverride(t *testing.T) {
	ca := newTestCA(t, "ca")
	l := ca.leaf(t, time.Time{}, time.Time{})
	addr, _, _ := tlsServer(t, l, nil)
	caFile := writeFile(t, t.TempDir(), "ca.pem", ca.certPEM)
	// The leaf is valid for exitward.test; connect by IP and verify the name.
	c, err := NewServerClient("https://"+addr, configTLS(caFile, "exitward.test"), 5*time.Second, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := get(c, "https://"+addr+"/"); err != nil {
		t.Fatalf("server_name exitward.test: %v", err)
	}
	wrong, err := NewServerClient("https://"+addr, configTLS(caFile, "other.test"), 5*time.Second, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := get(wrong, "https://"+addr+"/"); err == nil {
		t.Fatal("server_name other.test accepted a certificate for exitward.test")
	}
}

func TestServerClientCAFileRotation(t *testing.T) {
	ca1, ca2 := newTestCA(t, "ca1"), newTestCA(t, "ca2")
	ca1Leaf := ca1.leaf(t, time.Time{}, time.Time{})
	addr, certPath, keyPath := tlsServer(t, ca1Leaf, nil)
	caFile := writeFile(t, t.TempDir(), "ca.pem", ca1.certPEM)
	c, err := NewServerClient("https://"+addr, configTLS(caFile, ""), 5*time.Second, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	c.tr.checkEvery = 20 * time.Millisecond
	l1 := mustParseLeaf(ca1Leaf)
	if err := get(c, "https://"+addr+"/"); err != nil || !c.servedNotAfter().Equal(l1.NotAfter) {
		t.Fatalf("initial: err=%v", err)
	}

	// The server moves to a certificate from a new CA the agent does not
	// trust yet: new connections fail verification.
	l2 := ca2.leaf(t, time.Time{}, time.Time{})
	replaceFile(t, keyPath, l2.keyPEM)
	replaceFile(t, certPath, l2.certPEM)
	waitFor(t, "ca2 certificate refused", func() bool {
		c.HTTP.CloseIdleConnections()
		return get(c, "https://"+addr+"/") != nil
	})

	// The agent's ca_file gains the new CA (rename): accepted without restart.
	replaceFile(t, caFile, append(append([]byte{}, ca1.certPEM...), ca2.certPEM...))
	waitFor(t, "ca2 certificate accepted", func() bool { return get(c, "https://"+addr+"/") == nil })

	// A broken bundle keeps the previous one and degrades health.
	replaceFile(t, caFile, []byte("-----BEGIN CERTIFICATE-----\ngarbage"))
	waitFor(t, "ca reload failure reported", func() bool {
		c.HTTP.CloseIdleConnections()
		_ = get(c, "https://"+addr+"/")
		a, _ := c.Adapter(time.Now())
		return a.Status == "degraded" && strings.Contains(a.LastError, "ca_file")
	})
	c.HTTP.CloseIdleConnections()
	if err := get(c, "https://"+addr+"/"); err != nil {
		t.Fatalf("previous bundle should stay in use: %v", err)
	}

	// A bundle with only the old CA is reloaded too: the ca2 server
	// certificate is refused again, and health recovers.
	replaceFile(t, caFile, ca1.certPEM)
	waitFor(t, "ca2 no longer trusted", func() bool {
		c.HTTP.CloseIdleConnections()
		return get(c, "https://"+addr+"/") != nil
	})
	if a, _ := c.Adapter(time.Now()); a.LastError != "" {
		t.Fatalf("health after good reload: %+v", a)
	}
}

func TestServerClientNeverFollowsRedirects(t *testing.T) {
	var otherHits, otherAuth atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		if r.Header.Get("Authorization") != "" {
			otherAuth.Add(1)
		}
	}))
	defer other.Close()
	ca := newTestCA(t, "ca")
	addr, _, _ := tlsServer(t, ca.leaf(t, time.Time{}, time.Time{}), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Downgrade and cross-host redirect in one.
		http.Redirect(w, r, other.URL+"/api/v1/ingest", http.StatusTemporaryRedirect)
	}))
	c, err := NewServerClient("https://"+addr, configTLS(writeFile(t, t.TempDir(), "ca.pem", ca.certPEM), ""), 5*time.Second, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := get(c, "https://"+addr+"/api/v1/ingest"); err == nil {
		t.Fatal("a redirect must not count as success")
	}
	if otherHits.Load() != 0 || otherAuth.Load() != 0 {
		t.Fatalf("redirect followed: hits=%d with_auth=%d", otherHits.Load(), otherAuth.Load())
	}
}

func TestServerClientOriginGuard(t *testing.T) {
	var hits atomic.Int64
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer plain.Close()
	host := strings.TrimPrefix(plain.URL, "http://")
	c, err := NewServerClient("https://"+host, configTLS("", ""), 5*time.Second, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	// Same host over http:// (downgrade) and another host are refused
	// before any connection is made.
	for _, u := range []string{plain.URL + "/api/v1/ingest", "https://example.invalid/api/v1/ingest"} {
		if err := get(c, u); !errors.Is(err, ErrWrongDestination) {
			t.Errorf("%s: err = %v, want ErrWrongDestination", u, err)
		}
	}
	// The https URL against a plain-HTTP server fails the handshake and is
	// never retried over http.
	if err := get(c, "https://"+host+"/api/v1/ingest"); err == nil {
		t.Fatal("https request to a plain HTTP server succeeded")
	}
	if hits.Load() != 0 {
		t.Fatalf("plain HTTP handler was reached %d times", hits.Load())
	}
}

func TestServerClientPlainHTTPUnchanged(t *testing.T) {
	var auth atomic.Value
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth.Store(r.Header.Get("Authorization"))
	}))
	defer plain.Close()
	c, err := NewServerClient(plain.URL, config.AgentTLSConfig{}, 5*time.Second, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := get(c, plain.URL+"/api/v1/ingest"); err != nil {
		t.Fatal(err)
	}
	if auth.Load() != "Bearer secret-token" {
		t.Fatalf("auth = %v", auth.Load())
	}
	if _, ok := c.Adapter(time.Now()); ok {
		t.Fatal("plain HTTP must not report a server_tls adapter")
	}
	if _, err := NewServerClient(plain.URL, configTLS("/x.pem", ""), time.Second, quietLogger()); err == nil {
		t.Fatal("server_tls with http:// server_url must be rejected")
	}
}

func TestServerClientAdapterExpiry(t *testing.T) {
	ca := newTestCA(t, "ca")
	// 90-day certificate with 10 days left: degraded.
	l := ca.leaf(t, time.Now().Add(-80*24*time.Hour), time.Now().Add(10*24*time.Hour))
	addr, _, _ := tlsServer(t, l, nil)
	c, err := NewServerClient("https://"+addr, configTLS(writeFile(t, t.TempDir(), "ca.pem", ca.certPEM), ""), 5*time.Second, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	a, ok := c.Adapter(time.Now())
	if !ok || a.Name != ServerTLSAdapter || a.Status != "ok" || a.Counters != nil {
		t.Fatalf("before any handshake: %+v ok=%v", a, ok)
	}
	if err := get(c, "https://"+addr+"/"); err != nil {
		t.Fatal(err)
	}
	a, _ = c.Adapter(time.Now())
	if a.Status != "degraded" || !strings.Contains(a.Reason, "expires in") || a.Counters["cert_not_after_unix"] != mustParseLeaf(l).NotAfter.Unix() {
		t.Fatalf("near expiry: %+v", a)
	}
	if a, _ := c.Adapter(time.Now().Add(-60 * 24 * time.Hour)); a.Status != "ok" {
		t.Fatalf("with plenty of lifetime left: %+v", a)
	}
}

// A long-lived keep-alive connection across a server renewal: the agent
// must learn the renewed certificate (no false degraded) without
// re-handshaking on every request.
func TestServerClientLearnsRenewalOnLongLivedConnection(t *testing.T) {
	ca := newTestCA(t, "ca")
	old := ca.leaf(t, time.Now().Add(-80*24*time.Hour), time.Now().Add(10*24*time.Hour))
	addr, certPath, keyPath := tlsServer(t, old, nil)
	c, err := NewServerClient("https://"+addr, configTLS(writeFile(t, t.TempDir(), "ca.pem", ca.certPEM), ""), 5*time.Second, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	c.maxConnAge, c.recycleRetry = 300*time.Millisecond, 10*time.Millisecond

	requests := 0
	do := func() {
		t.Helper()
		if err := get(c, "https://"+addr+"/"); err != nil {
			t.Fatal(err)
		}
		requests++
	}
	// Steady traffic below maxConnAge reuses one connection.
	for i := 0; i < 10; i++ {
		do()
		time.Sleep(10 * time.Millisecond)
	}
	if a, _ := c.Adapter(time.Now()); a.EventsRead != 1 || a.Status != "degraded" {
		t.Fatalf("before renewal: want 1 handshake and degraded (10 of 90 days left), got %+v", a)
	}

	fresh := ca.leaf(t, time.Now().Add(-time.Hour), time.Now().Add(89*24*time.Hour))
	replaceFile(t, keyPath, fresh.keyPEM)
	replaceFile(t, certPath, fresh.certPEM)
	waitFor(t, "renewed certificate reported", func() bool {
		do()
		a, _ := c.Adapter(time.Now())
		return a.Status == "ok" && a.Counters["cert_not_after_unix"] == mustParseLeaf(fresh).NotAfter.Unix()
	})
	a, _ := c.Adapter(time.Now())
	if a.EventsRead*4 > int64(requests) {
		t.Fatalf("handshake churn: %d handshakes for %d requests", a.EventsRead, requests)
	}
}

// A server whose renewal stopped keeps being reported after recycling.
func TestServerClientStillReportsStalledRenewal(t *testing.T) {
	ca := newTestCA(t, "ca")
	old := ca.leaf(t, time.Now().Add(-80*24*time.Hour), time.Now().Add(10*24*time.Hour))
	addr, _, _ := tlsServer(t, old, nil)
	c, err := NewServerClient("https://"+addr, configTLS(writeFile(t, t.TempDir(), "ca.pem", ca.certPEM), ""), 5*time.Second, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	c.maxConnAge, c.recycleRetry = 50*time.Millisecond, 10*time.Millisecond
	waitFor(t, "several handshakes", func() bool {
		if err := get(c, "https://"+addr+"/"); err != nil {
			t.Fatal(err)
		}
		a, _ := c.Adapter(time.Now())
		if a.Status != "degraded" {
			t.Fatalf("stalled renewal not reported: %+v", a)
		}
		return a.EventsRead >= 3
	})
}
