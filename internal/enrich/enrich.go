// Package enrich implements Exitward's SSRF-hardened asynchronous enricher:
// a bounded worker queue with single-flight de-duplication, a persistent
// positive/negative cache (enrichment_cache), and RDAP domain-age lookups over
// an HTTP transport that refuses to dial non-public addresses.
package enrich

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/store"
)

var (
	ErrBlockedAddress = errors.New("enrichment target resolves to a non-public address (SSRF guard)")
	ErrUnsupported    = errors.New("no RDAP service for this domain")
)

// ResultFunc is invoked once per enqueued target after its lookup (or cache hit).
type ResultFunc func(ctx context.Context, target string, rec *store.EnrichmentRecord)

// Enricher is a bounded asynchronous RDAP enricher.
type Enricher struct {
	cfg    config.EnrichmentConfig
	store  store.Store
	client *http.Client
	onRes  ResultFunc
	now    func() time.Time

	queue chan job

	mu         sync.Mutex
	inflight   map[string][]string  // registrable domain -> waiting original targets
	lastForced map[string]time.Time // registrable domain -> last forced refresh
	dropped    int64

	bootMu      sync.Mutex
	bootstrap   map[string]string // tld -> RDAP base URL
	bootFetched time.Time
}

type job struct {
	targetType string
	target     string
	force      bool
}

// New builds an enricher. It does not start workers; call Start.
func New(cfg config.EnrichmentConfig, st store.Store, onResult ResultFunc) *Enricher {
	cfg = cfg.WithDefaults()
	return &Enricher{
		cfg:        cfg,
		store:      st,
		client:     NewSafeHTTPClient(time.Duration(cfg.TimeoutSec)*time.Second, cfg.UnsafeAllowPrivateTargets),
		onRes:      onResult,
		now:        func() time.Time { return time.Now().UTC() },
		queue:      make(chan job, cfg.QueueSize),
		inflight:   make(map[string][]string),
		lastForced: make(map[string]time.Time),
	}
}

func (e *Enricher) Enabled() bool { return e != nil && e.cfg.Enabled }

// Dropped reports jobs rejected because the bounded queue was full.
func (e *Enricher) Dropped() int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.dropped
}

// Start launches cfg.Workers goroutines that drain the queue until ctx ends.
func (e *Enricher) Start(ctx context.Context, wg *sync.WaitGroup) {
	for i := 0; i < e.cfg.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case j := <-e.queue:
					e.process(ctx, j)
				}
			}
		}()
	}
}

// Enqueue schedules a lookup without blocking. Forced refreshes bypass the
// cache but are rate limited per registrable domain (force_cooldown_sec).
// Returns false when disabled, unsupported, rate limited, or the queue is full.
func (e *Enricher) Enqueue(targetType, target string, force bool) bool {
	if !e.Enabled() || targetType != "domain" {
		return false
	}
	norm, err := domain.Normalize(target)
	if err != nil {
		return false
	}
	if force {
		reg := registrable(norm)
		e.mu.Lock()
		if last, ok := e.lastForced[reg]; ok && e.now().Sub(last) < time.Duration(e.cfg.ForceCooldownSec)*time.Second {
			e.mu.Unlock()
			return false
		}
		e.lastForced[reg] = e.now()
		e.mu.Unlock()
	}
	select {
	case e.queue <- job{targetType: targetType, target: norm, force: force}:
		return true
	default:
		e.mu.Lock()
		e.dropped++
		e.mu.Unlock()
		return false
	}
}

func registrable(target string) string {
	if _, err := netip.ParseAddr(strings.Trim(target, "[]")); err == nil {
		return "" // IP literals have no registrable domain
	}
	if reg := domain.ETLDPlusOne(target); reg != "" {
		return reg
	}
	return target
}

func (e *Enricher) process(ctx context.Context, j job) {
	reg := registrable(j.target)
	if !j.force {
		if rec, err := e.store.GetEnrichment(ctx, "domain", reg); err == nil && rec.Status != "pending" && e.now().Before(rec.ExpiresAt) {
			e.deliver(ctx, j.target, rec)
			return
		}
	}
	// Single-flight: concurrent requests for the same registrable domain wait
	// for the in-flight lookup instead of issuing duplicate RDAP queries.
	e.mu.Lock()
	if waiters, busy := e.inflight[reg]; busy {
		e.inflight[reg] = append(waiters, j.target)
		e.mu.Unlock()
		return
	}
	e.inflight[reg] = []string{j.target}
	e.mu.Unlock()

	rec := e.LookupDomain(ctx, reg)
	if err := e.store.UpsertEnrichment(ctx, *rec); err != nil && ctx.Err() == nil {
		rec.LastError = strings.TrimSpace(rec.LastError + "; cache write: " + err.Error())
	}

	e.mu.Lock()
	waiters := e.inflight[reg]
	delete(e.inflight, reg)
	e.mu.Unlock()
	seen := map[string]bool{}
	for _, t := range waiters {
		if !seen[t] {
			seen[t] = true
			e.deliver(ctx, t, rec)
		}
	}
}

func (e *Enricher) deliver(ctx context.Context, target string, rec *store.EnrichmentRecord) {
	if e.onRes != nil {
		e.onRes(ctx, target, rec)
	}
}

// LookupDomain performs a synchronous RDAP lookup for a registrable domain and
// returns a cache record (status "fresh" on success, "unavailable" with
// last_error and a short negative TTL on failure). It never panics or blocks
// beyond the configured timeout.
func (e *Enricher) LookupDomain(ctx context.Context, reg string) *store.EnrichmentRecord {
	now := e.now()
	rec := &store.EnrichmentRecord{TargetType: "domain", Target: reg, FetchedAt: now, TIMatchesJSON: "[]"}
	base, err := e.rdapBase(ctx, reg)
	if err == nil {
		rec.RDAPServer = base
		var info *rdapDomain
		info, err = e.fetchRDAP(ctx, strings.TrimRight(base, "/")+"/domain/"+url.PathEscape(reg))
		if err == nil {
			rec.Status = "fresh"
			rec.ExpiresAt = now.Add(time.Duration(e.cfg.FreshTTLSec) * time.Second)
			if t := info.registrationTime(); t != nil {
				rec.RegisteredAt = t
				age := int(now.Sub(*t).Hours() / 24)
				if age < 0 {
					age = 0
				}
				rec.DomainAgeDays = &age
			}
			rec.Registrar = info.registrar()
			return rec
		}
	}
	rec.Status = "unavailable"
	rec.LastError = truncate(err.Error(), 300)
	rec.ExpiresAt = now.Add(time.Duration(e.cfg.NegativeTTLSec) * time.Second)
	return rec
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func (e *Enricher) rdapBase(ctx context.Context, reg string) (string, error) {
	if e.cfg.RDAPBaseURL != "" {
		return e.cfg.RDAPBaseURL, nil
	}
	tld := reg
	if i := strings.LastIndex(reg, "."); i >= 0 {
		tld = reg[i+1:]
	}
	e.bootMu.Lock()
	defer e.bootMu.Unlock()
	if e.bootstrap == nil || e.now().Sub(e.bootFetched) > 24*time.Hour {
		m, err := e.fetchBootstrap(ctx)
		if err != nil {
			if e.bootstrap == nil {
				return "", fmt.Errorf("rdap bootstrap: %w", err)
			}
		} else {
			e.bootstrap, e.bootFetched = m, e.now()
		}
	}
	if base, ok := e.bootstrap[tld]; ok {
		return base, nil
	}
	return "", ErrUnsupported
}

func (e *Enricher) fetchBootstrap(ctx context.Context) (map[string]string, error) {
	body, err := e.get(ctx, e.cfg.RDAPBootstrapURL, "application/json")
	if err != nil {
		return nil, err
	}
	var reg struct {
		Services [][][]string `json:"services"`
	}
	if err := json.Unmarshal(body, &reg); err != nil {
		return nil, fmt.Errorf("decode bootstrap: %w", err)
	}
	out := make(map[string]string)
	for _, svc := range reg.Services {
		if len(svc) < 2 || len(svc[1]) == 0 {
			continue
		}
		base := ""
		for _, u := range svc[1] {
			if strings.HasPrefix(u, "https://") {
				base = u
				break
			}
		}
		if base == "" {
			continue
		}
		for _, tld := range svc[0] {
			out[strings.ToLower(tld)] = base
		}
	}
	return out, nil
}

func (e *Enricher) get(ctx context.Context, rawURL, accept string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "exitward-enricher/1")
	resp, err := e.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, e.cfg.MaxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > e.cfg.MaxResponseBytes {
		return nil, fmt.Errorf("response exceeds %d bytes", e.cfg.MaxResponseBytes)
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("rdap: domain not found (HTTP 404)")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("rdap HTTP %d", resp.StatusCode)
	}
	return body, nil
}

type rdapDomain struct {
	Events []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	Entities []struct {
		Roles      []string          `json:"roles"`
		VCardArray []json.RawMessage `json:"vcardArray"`
	} `json:"entities"`
}

func (d *rdapDomain) registrationTime() *time.Time {
	for _, ev := range d.Events {
		if strings.EqualFold(ev.Action, "registration") {
			if t, err := time.Parse(time.RFC3339, ev.Date); err == nil {
				u := t.UTC()
				return &u
			}
		}
	}
	return nil
}

func (d *rdapDomain) registrar() string {
	for _, ent := range d.Entities {
		for _, r := range ent.Roles {
			if r != "registrar" || len(ent.VCardArray) < 2 {
				continue
			}
			var props [][]any
			if err := json.Unmarshal(ent.VCardArray[1], &props); err != nil {
				continue
			}
			for _, p := range props {
				if len(p) >= 4 && p[0] == "fn" {
					if s, ok := p[3].(string); ok {
						return truncate(s, 200)
					}
				}
			}
		}
	}
	return ""
}

func (e *Enricher) fetchRDAP(ctx context.Context, u string) (*rdapDomain, error) {
	body, err := e.get(ctx, u, "application/rdap+json, application/json")
	if err != nil {
		return nil, err
	}
	var d rdapDomain
	if err := json.Unmarshal(body, &d); err != nil {
		return nil, fmt.Errorf("decode rdap: %w", err)
	}
	return &d, nil
}

// ---------------------------------------------------------------- SSRF guard

var blockedPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
		"::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001:db8::/32",
		"fc00::/7", "fe80::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// IsBlockedAddr reports whether addr must never be dialed by the enricher:
// private, loopback, link-local, multicast, unspecified, CGNAT, documentation,
// benchmarking, reserved, and NAT64-embedded ranges.
func IsBlockedAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || !domain.IsPublicIP(addr) {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// NewSafeHTTPClient returns an HTTP client whose dialer validates every
// resolved address immediately before connect (defeating DNS rebinding),
// ignores ambient proxy settings, follows at most 3 https-only redirects, and
// bounds every phase with timeouts. allowPrivate disables the address guard
// (tests only; not reachable from YAML).
func NewSafeHTTPClient(timeout time.Duration, allowPrivate bool) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, _ syscall.RawConn) error {
			if allowPrivate {
				return nil
			}
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("%w: unparseable %q", ErrBlockedAddress, host)
			}
			if IsBlockedAddr(addr) {
				return fmt.Errorf("%w: %s", ErrBlockedAddress, addr)
			}
			return nil
		},
	}
	tr := &http.Transport{
		Proxy:                  nil, // never honor ambient HTTP(S)_PROXY
		DialContext:            dialer.DialContext,
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           8,
		IdleConnTimeout:        60 * time.Second,
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		ExpectContinueTimeout:  time.Second,
		MaxResponseHeaderBytes: 32 << 10,
		DisableCompression:     false,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" && !allowPrivate {
				return fmt.Errorf("refusing non-https redirect to %s", req.URL.Redacted())
			}
			return nil
		},
	}
}
