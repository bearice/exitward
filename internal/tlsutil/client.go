package tlsutil

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/protocol"
)

// ServerTLSAdapter is the agent health adapter name for the server link.
const ServerTLSAdapter = "server_tls"

// connMaxAge bounds how long the agent relies on one verified connection
// before it lets the pool re-handshake, so the server_tls health adapter sees
// a renewed server certificate within about an hour (far below the days-long
// expiry warning threshold). Only idle connections are closed: in-flight
// requests (policy sync, ingest) are never interrupted, and steady traffic
// costs one extra handshake per hour.
const connMaxAge = time.Hour

// recycleRetry spaces attempts when the connection was busy at the time.
const recycleRetry = time.Minute

// caCheckEvery bounds how often the agent's ca_file is checked for changes.
const caCheckEvery = 10 * time.Second

// ErrWrongDestination is returned when a request is not for the configured
// server origin (scheme and host). It keeps the bearer token from being sent
// over plain HTTP or to another host, whatever URL a caller builds.
var ErrWrongDestination = errors.New("request is not for the configured exitward server origin")

// ServerClient is the agent's HTTP client for exitward-server.
type ServerClient struct {
	// HTTP is shared by every agent-to-server caller (ingest, policy sync,
	// alert-control sync). It never follows redirects.
	HTTP *http.Client

	https bool
	tr    *rotatingTransport // nil for http://

	now          func() time.Time
	maxConnAge   time.Duration
	recycleRetry time.Duration

	mu          sync.Mutex
	notBefore   time.Time
	notAfter    time.Time
	subject     string
	handshake   int64
	handshakeAt time.Time
	lastRecycle time.Time
}

// NewServerClient builds the client for serverURL. For https:// it verifies
// the server against the system roots, or only against cfg.CAFile when set
// (re-read when the file changes). There is no way to skip verification and
// no fallback to http://.
func NewServerClient(serverURL string, cfg config.AgentTLSConfig, timeout time.Duration, logger *slog.Logger) (*ServerClient, error) {
	if logger == nil {
		logger = slog.Default()
	}
	u, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil {
		return nil, fmt.Errorf("parse server_url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	c := &ServerClient{https: scheme == "https", now: time.Now, maxConnAge: connMaxAge, recycleRetry: recycleRetry}
	var inner http.RoundTripper
	switch scheme {
	case "https":
		base := http.DefaultTransport.(*http.Transport).Clone()
		base.TLSClientConfig = &tls.Config{
			MinVersion:       tls.VersionTLS12,
			ServerName:       cfg.ServerName,
			VerifyConnection: c.observe,
		}
		c.tr = &rotatingTransport{base: base, caFile: cfg.CAFile, logger: logger, now: time.Now, checkEvery: caCheckEvery}
		if err := c.tr.init(); err != nil {
			return nil, err
		}
		inner = &recycler{c: c}
	case "http":
		if cfg.CAFile != "" || cfg.ServerName != "" {
			return nil, errors.New("server_tls requires an https:// server_url")
		}
		inner = http.DefaultTransport
	default:
		return nil, fmt.Errorf("server_url scheme %q is not supported", u.Scheme)
	}
	c.HTTP = &http.Client{
		Timeout:   timeout,
		Transport: &originGuard{scheme: scheme, host: strings.ToLower(u.Host), next: inner},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return c, nil
}

// observe runs after Go's normal chain and hostname verification succeeded
// and records the server certificate's validity for health reporting.
func (c *ServerClient) observe(cs tls.ConnectionState) error {
	if len(cs.PeerCertificates) == 0 {
		return nil
	}
	leaf := cs.PeerCertificates[0]
	c.mu.Lock()
	c.notBefore, c.notAfter, c.subject = leaf.NotBefore, leaf.NotAfter, leaf.Subject.CommonName
	c.handshake++
	c.handshakeAt = c.now()
	c.mu.Unlock()
	return nil
}

// Adapter reports the server TLS link for agent health. ok is false for a
// plain-HTTP server_url (no adapter is reported then). It is degraded when
// the ca_file reload failed or less than a sixth of the server certificate's
// lifetime remains (ACME renewal is failing).
func (c *ServerClient) Adapter(now time.Time) (protocol.Adapter, bool) {
	if !c.https {
		return protocol.Adapter{}, false
	}
	a := protocol.Adapter{Name: ServerTLSAdapter, Status: "ok"}
	c.mu.Lock()
	nb, na, n := c.notBefore, c.notAfter, c.handshake
	c.mu.Unlock()
	if n > 0 {
		a.EventsRead = n
		a.Counters = map[string]int64{"cert_not_after_unix": na.Unix()}
		if lowRemaining(nb, na, now) {
			a.Status = "degraded"
			a.Reason = fmt.Sprintf("server certificate expires in %s (not_after %s); check the ACME client on the server",
				na.Sub(now).Round(time.Hour), na.UTC().Format(time.RFC3339))
		}
	}
	if c.tr != nil {
		if err := c.tr.lastError(); err != "" {
			a.Status = "degraded"
			a.LastError = "server_tls.ca_file reload failed (still using the previous CA bundle): " + err
		}
	}
	return a, true
}

// recycler closes idle pooled connections once the last verified handshake
// is older than maxConnAge, so the next request handshakes again and the
// health adapter reports the certificate the server serves now. A server
// whose renewal really stopped keeps presenting the old certificate and
// stays reported.
type recycler struct{ c *ServerClient }

func (r *recycler) RoundTrip(req *http.Request) (*http.Response, error) {
	r.c.maybeRecycle()
	return r.c.tr.RoundTrip(req)
}

func (r *recycler) CloseIdleConnections() { r.c.tr.CloseIdleConnections() }

func (c *ServerClient) maybeRecycle() {
	now := c.now()
	c.mu.Lock()
	due := c.handshake > 0 && now.Sub(c.handshakeAt) >= c.maxConnAge && now.Sub(c.lastRecycle) >= c.recycleRetry
	if due {
		c.lastRecycle = now
	}
	c.mu.Unlock()
	if due {
		c.tr.CloseIdleConnections()
	}
}

// originGuard refuses requests outside the configured server origin.
type originGuard struct {
	scheme, host string
	next         http.RoundTripper
}

func (g *originGuard) RoundTrip(req *http.Request) (*http.Response, error) {
	if !strings.EqualFold(req.URL.Scheme, g.scheme) || !strings.EqualFold(req.URL.Host, g.host) {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, fmt.Errorf("%w: %s://%s", ErrWrongDestination, req.URL.Scheme, req.URL.Host)
	}
	return g.next.RoundTrip(req)
}

// CloseIdleConnections lets http.Client.CloseIdleConnections reach the
// pooled connections behind the guard.
func (g *originGuard) CloseIdleConnections() {
	if ci, ok := g.next.(interface{ CloseIdleConnections() }); ok {
		ci.CloseIdleConnections()
	}
}

// rotatingTransport swaps in a new http.Transport when ca_file changes, so
// new connections verify against the new bundle. A bad or unreadable new
// bundle keeps the previous transport.
type rotatingTransport struct {
	base       *http.Transport
	caFile     string
	logger     *slog.Logger
	now        func() time.Time
	checkEvery time.Duration

	cur atomic.Pointer[http.Transport]

	mu            sync.Mutex
	sig           fileSig
	lastCheck     time.Time
	lastFull      time.Time
	lastPEM       []byte
	lastErr       string
	lastErrLogged time.Time
}

func (t *rotatingTransport) init() error {
	if t.caFile == "" {
		t.cur.Store(t.base)
		return nil
	}
	sig, pem, pool, err := loadCA(t.caFile)
	if err != nil {
		return err
	}
	now := t.now()
	t.sig, t.lastPEM, t.lastCheck, t.lastFull = sig, pem, now, now
	t.cur.Store(t.withPool(pool))
	return nil
}

func (t *rotatingTransport) withPool(pool *x509.CertPool) *http.Transport {
	tr := t.base.Clone()
	tr.TLSClientConfig.RootCAs = pool
	return tr
}

func (t *rotatingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.check()
	return t.cur.Load().RoundTrip(req)
}

func (t *rotatingTransport) CloseIdleConnections() { t.cur.Load().CloseIdleConnections() }

func (t *rotatingTransport) lastError() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lastErr
}

func (t *rotatingTransport) check() {
	if t.caFile == "" || !t.mu.TryLock() {
		return
	}
	defer t.mu.Unlock()
	now := t.now()
	if now.Sub(t.lastCheck) < t.checkEvery {
		return
	}
	t.lastCheck = now
	if sig, err := statSig(t.caFile); err == nil && t.lastErr == "" && sig.same(t.sig) && now.Sub(t.lastFull) < fullReloadEvery {
		return
	}
	sig, pem, pool, err := loadCA(t.caFile)
	if err != nil {
		msg := err.Error()
		if msg != t.lastErr || now.Sub(t.lastErrLogged) >= errLogEvery {
			t.logger.Warn("server_tls.ca_file reload failed; keeping previous CA bundle", "err", msg, "ca_file", t.caFile)
			t.lastErrLogged = now
		}
		t.lastErr = msg
		return
	}
	t.lastFull, t.sig = now, sig
	if t.lastErr != "" {
		t.logger.Info("server_tls.ca_file is valid again", "ca_file", t.caFile)
		t.lastErr = ""
	}
	if string(pem) == string(t.lastPEM) {
		return
	}
	t.lastPEM = pem
	old := t.cur.Swap(t.withPool(pool))
	old.CloseIdleConnections()
	t.logger.Info("server_tls.ca_file reloaded", "ca_file", t.caFile)
}

func loadCA(path string) (fileSig, []byte, *x509.CertPool, error) {
	sig, err := statSig(path)
	if err != nil {
		return sig, nil, nil, fmt.Errorf("stat server_tls.ca_file: %w", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return sig, nil, nil, fmt.Errorf("read server_tls.ca_file: %w", err)
	}
	pool, err := parseCABundle(raw)
	if err != nil {
		return sig, nil, nil, fmt.Errorf("server_tls.ca_file %s: %w", path, err)
	}
	return sig, raw, pool, nil
}

// parseCABundle is strict: every PEM block must be a parsable CERTIFICATE
// and nothing but whitespace may follow the last block, so a half-written
// bundle is rejected instead of silently trusting only its first part.
func parseCABundle(raw []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	n := 0
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block %q", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certificate %d: %w", n+1, err)
		}
		pool.AddCert(cert)
		n++
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("trailing data after the last PEM certificate (truncated or partially written file?)")
	}
	if n == 0 {
		return nil, errors.New("no PEM certificates found")
	}
	return pool, nil
}

// servedNotAfter is the NotAfter of the last verified server certificate.
func (c *ServerClient) servedNotAfter() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.notAfter
}
