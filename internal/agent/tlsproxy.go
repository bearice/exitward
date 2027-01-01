package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/proxy"
)

// Proxy telemetry wire mapping. Only existing protocol fields are used so
// that older servers, which re-hash decoded events, keep accepting batches:
//   - l7_observation (when an SNI was validated) and flow_summary carry the
//     two-leg attribution, both keyed by sensor_flow_id = proxy_connection_id;
//   - an external_signal with SignatureOrScenario "exitward/tls_proxy/..."
//     and metadata provenance=exitward carries verdict, deny_reason,
//     policy_revision, proxy_egress_dst and dial_outcome. Exitward-provenance
//     signals are stored as evidence and never raised as reviews.
const (
	ProxyCapturePoint   = "tls-proxy"
	ProxySignalSource   = "exitward_proxy"
	ProxySignalType     = "proxy_connection"
	proxySensorSuffix   = ":tls-proxy"
	ProxyAdapterName    = "tls_proxy"
	proxyScenarioPrefix = "exitward/tls_proxy/"

	// Phase 3D HTTP/1.x origin-form proxy: same wire kinds, its own capture
	// point / sensor suffix / scenario prefix and AppProto "http".
	HTTPProxyCapturePoint   = "http-proxy"
	httpProxySensorSuffix   = ":http-proxy"
	httpProxyScenarioPrefix = "exitward/http_proxy/"
)

// TLSProxyTelemetry is a bounded queue of proxy telemetry events drained by
// the agent collector into the spool. Overflow drops whole connection
// records and is counted.
type TLSProxyTelemetry struct {
	baseSensorID     string
	sensorInstanceID string
	sensorRunID      string
	max              int

	mu      sync.Mutex
	pending []protocol.TelemetryEvent
	drops   int64
	records int64
}

// NewTLSProxyTelemetry returns a queue holding at most maxEvents events.
func NewTLSProxyTelemetry(sensorInstanceID, sensorRunID string, maxEvents int) *TLSProxyTelemetry {
	if maxEvents <= 0 {
		maxEvents = 8192
	}
	return &TLSProxyTelemetry{baseSensorID: sensorInstanceID, sensorInstanceID: sensorInstanceID + proxySensorSuffix, sensorRunID: sensorRunID, max: maxEvents}
}

// Record is a proxy.Sink: it converts and enqueues one connection record.
func (q *TLSProxyTelemetry) Record(r proxy.ConnectionRecord) {
	sensor := q.sensorInstanceID
	if r.AppProto == proxy.ProtocolHTTP {
		sensor = q.baseSensorID + httpProxySensorSuffix
	}
	evs := ProxyRecordEvents(sensor, q.sensorRunID, r)
	q.mu.Lock()
	defer q.mu.Unlock()
	q.records++
	if len(q.pending)+len(evs) > q.max {
		q.drops++
		return
	}
	q.pending = append(q.pending, evs...)
}

// Pending is the current queue depth.
func (q *TLSProxyTelemetry) Pending() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.pending)
}

// Drain removes and returns up to n queued events (n <= 0: all).
func (q *TLSProxyTelemetry) Drain(n int) []protocol.TelemetryEvent {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.pending) == 0 {
		return nil
	}
	if n <= 0 || n > len(q.pending) {
		n = len(q.pending)
	}
	out := make([]protocol.TelemetryEvent, n)
	copy(out, q.pending[:n])
	clear(q.pending[:n])
	q.pending = q.pending[n:]
	if len(q.pending) == 0 {
		q.pending = nil
	}
	return out
}

// Stats returns (records seen, records dropped).
func (q *TLSProxyTelemetry) Stats() (int64, int64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.records, q.drops
}

func apString(ap interface {
	IsValid() bool
	String() string
}) string {
	if !ap.IsValid() {
		return ""
	}
	return ap.String()
}

// ProxyRecordEvents maps one connection record to wire events.
func ProxyRecordEvents(sensorInstanceID, sensorRunID string, r proxy.ConnectionRecord) []protocol.TelemetryEvent {
	isHTTP := r.AppProto == proxy.ProtocolHTTP
	capture, appProto, scenario := ProxyCapturePoint, "tls", proxyScenarioPrefix
	if isHTTP {
		capture, appProto, scenario = HTTPProxyCapturePoint, "http", httpProxyScenarioPrefix
	}
	base := protocol.TelemetryEvent{SensorInstanceID: sensorInstanceID, SensorRunID: sensorRunID, SensorFlowID: r.ProxyConnectionID,
		CapturePoint: capture, ObservedAt: r.StartedAt.UTC()}
	src, dst := r.ClientSrc.Addr().Unmap(), r.OrigDst.Addr().Unmap()
	var out []protocol.TelemetryEvent
	domainName := r.ValidatedSNI
	if src.IsValid() && dst.IsValid() {
		l7 := func(id string, obs *protocol.L7Observation) {
			ev := base
			ev.Kind, ev.EventID = protocol.EventKindL7Observation, r.ProxyConnectionID+id
			obs.SrcIP, obs.SrcPort, obs.DstIP, obs.DstPort, obs.L4Proto = src.String(), int(r.ClientSrc.Port()), dst.String(), int(r.OrigDst.Port()), "tcp"
			ev.L7 = obs
			out = append(out, ev)
		}
		if isHTTP {
			// One l7_observation per distinct authorized Host on the
			// keep-alive connection, all on the same sensor_flow_id.
			for i, h := range r.HTTPHosts {
				id := ":l7"
				if i > 0 {
					id = ":l7-" + strconv.Itoa(i+1)
				}
				l7(id, &protocol.L7Observation{AppProto: "http", HTTPHost: h})
				domainName = h
			}
		} else if r.ValidatedSNI != "" {
			hasSNI := true
			l7(":l7", &protocol.L7Observation{AppProto: "tls", SNI: r.ValidatedSNI, HasSNI: &hasSNI})
		}
		ev := base
		ev.Kind, ev.EventID = protocol.EventKindFlowSummary, r.ProxyConnectionID+":flow"
		ev.Flow = &protocol.FlowSummary{SrcIP: src.String(), SrcPort: int(r.ClientSrc.Port()), DstIP: dst.String(), DstPort: int(r.OrigDst.Port()),
			L4Proto: "tcp", AppProto: appProto, BytesOut: r.BytesOut, BytesIn: r.BytesIn, DurationSec: int(math.Ceil(r.DurationSec)),
			StartedAt: r.StartedAt.UTC(), EndedAt: r.EndedAt.UTC(), State: "closed"}
		out = append(out, ev)
	}
	ev := base
	ev.Kind, ev.EventID = protocol.EventKindExternalSignal, r.ProxyConnectionID+":verdict"
	sig := &protocol.ExternalSignal{Source: ProxySignalSource, SignalType: ProxySignalType, L4Proto: "tcp", Severity: "info",
		SignatureOrScenario: scenario + r.Verdict, Category: "proxy_" + r.Verdict, Action: r.Verdict,
		Metadata: map[string]string{
			"provenance":          "exitward",
			"proxy_connection_id": r.ProxyConnectionID,
			"client_src":          apString(r.ClientSrc),
			"orig_dst":            apString(r.OrigDst),
			"validated_sni":       r.ValidatedSNI,
			"proxy_egress_dst":    apString(r.ProxyEgressDst),
			"policy_revision":     strconv.FormatInt(r.PolicyRevision, 10),
			"bundle_sha256":       r.BundleSHA256,
			"host_id":             r.HostID,
			"verdict":             r.Verdict,
			"deny_reason":         r.DenyReason,
			"matched_rule_id":     r.MatchedRuleID,
			"dial_outcome":        r.DialOutcome,
			"bytes_out":           strconv.FormatInt(r.BytesOut, 10),
			"bytes_in":            strconv.FormatInt(r.BytesIn, 10),
			"duration_sec":        strconv.FormatFloat(r.DurationSec, 'f', 3, 64),
			"evict_reason":        r.EvictReason,
		}}
	if isHTTP {
		sig.Metadata["app_proto"] = "http"
		sig.Metadata["http_hosts"] = strings.Join(r.HTTPHosts, ",")
		sig.Metadata["requests"] = strconv.Itoa(r.Requests)
	} else {
		sig.Metadata["ech"] = strconv.FormatBool(r.ECH)
	}
	if src.IsValid() {
		sig.SrcIP = src.String()
	}
	if dst.IsValid() {
		sig.DstIP, sig.DstPort = dst.String(), int(r.OrigDst.Port())
		// The server drops signals whose IP indicator is non-public; keep
		// denies towards prohibited ranges as evidence by omitting it.
		if domain.IsPublicIP(dst) {
			sig.Indicator = dst.String()
		}
	}
	if domainName != "" {
		sig.Domain, sig.DomainSource = domainName, "tls_proxy_sni"
		if isHTTP {
			sig.DomainSource = "http_proxy_host"
		}
	}
	for k, v := range sig.Metadata {
		if v == "" {
			delete(sig.Metadata, k)
		}
	}
	ev.Signal = sig
	return append(out, ev)
}

// ListenFunc opens one proxy listener (proxy.ListenTransparent in production).
type ListenFunc func(ctx context.Context, addr string) (net.Listener, error)

// TLSProxy owns the in-agent transparent TLS-SNI proxy, the optional
// Phase 3D HTTP/1.x origin-form proxy (proxy.http_enabled) and their
// listeners. Both servers verify and activate every generation themselves.
type TLSProxy struct {
	srv       *proxy.Server
	httpSrv   *proxy.Server // nil unless http_enabled
	cfg       config.ProxyConfig
	tel       *TLSProxyTelemetry
	addrs     []string
	httpAddrs []string
}

// NewTLSProxy builds the proxy from config. The proxy pins the same
// policy public key as policy_sync and verifies every envelope itself.
func NewTLSProxy(cfg config.ProxyConfig, ps config.PolicySyncConfig, localCIDRs []string, tel *TLSProxyTelemetry, opts ...func(*proxy.Options)) (*TLSProxy, error) {
	trust, err := ps.ParseTrust()
	if err != nil {
		return nil, err
	}
	resolvers, err := cfg.Resolvers()
	if err != nil {
		return nil, err
	}
	prohibited, err := cfg.Prohibited(localCIDRs)
	if err != nil {
		return nil, err
	}
	o := proxy.Options{
		Trust:            trust,
		MaxClockSkew:     time.Duration(ps.MaxClockSkewSec) * time.Second,
		DNSMode:          cfg.DNSValidationMode,
		ECHPolicy:        cfg.ECHPolicy,
		Resolver:         proxy.NewDNSValidator(resolvers, time.Duration(cfg.DNSTimeoutMs)*time.Millisecond, cfg.DNSCacheMaxEntries),
		ExtraProhibited:  prohibited,
		HandshakeTimeout: time.Duration(cfg.HandshakeTimeoutSec) * time.Second,
		DialTimeout:      time.Duration(cfg.DialTimeoutSec) * time.Second,
		IdleTimeout:      time.Duration(cfg.IdleTimeoutSec) * time.Second,
		MaxConns:         cfg.MaxConns,
	}
	if tel != nil {
		o.Sink = tel.Record
	}
	for _, f := range opts {
		f(&o)
	}
	srv, err := proxy.NewServer(o)
	if err != nil {
		return nil, err
	}
	p := &TLSProxy{srv: srv, cfg: cfg, tel: tel, addrs: cfg.ListenAddrs()}
	if cfg.HTTPEnabled {
		ho := o
		ho.Protocol = proxy.ProtocolHTTP
		if p.httpSrv, err = proxy.NewServer(ho); err != nil {
			srv.Close()
			return nil, err
		}
		p.httpAddrs = cfg.HTTPListenAddrs()
	}
	return p, nil
}

// Start opens every configured listener and serves until ctx ends. If any
// listener cannot be opened, all are closed and the proxy stays down (the
// coordinator then withholds nft commits: fail closed).
func (p *TLSProxy) Start(ctx context.Context, wg *sync.WaitGroup, listen ListenFunc, logger *slog.Logger) error {
	type bound struct {
		srv  *proxy.Server
		ln   net.Listener
		kind string
	}
	var lns []bound
	closeAll := func() {
		for _, b := range lns {
			b.ln.Close()
		}
		p.Close()
	}
	plan := []struct {
		srv   *proxy.Server
		addrs []string
		kind  string
	}{{p.srv, p.addrs, "tls"}, {p.httpSrv, p.httpAddrs, "http"}}
	for _, pl := range plan {
		if pl.srv == nil {
			continue
		}
		for _, a := range pl.addrs {
			ln, err := listen(ctx, a)
			if err != nil {
				closeAll()
				return fmt.Errorf("%s proxy listen %s: %w", pl.kind, a, err)
			}
			lns = append(lns, bound{pl.srv, ln, pl.kind})
		}
	}
	for _, b := range lns {
		addr, kind := b.ln.Addr().String(), b.kind
		if err := b.srv.Go(b.ln, wg, func(err error) {
			if err != nil && !errors.Is(err, net.ErrClosed) && logger != nil {
				logger.Error(kind+" proxy listener stopped", "addr", addr, "err", err)
			}
		}); err != nil {
			closeAll()
			return fmt.Errorf("%s proxy serve %s: %w", kind, addr, err)
		}
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-ctx.Done()
		p.Close()
	}()
	return nil
}

// Server exposes the underlying TLS proxy (tests).
func (p *TLSProxy) Server() *proxy.Server { return p.srv }

// HTTPServer exposes the HTTP/1.x proxy (nil unless http_enabled).
func (p *TLSProxy) HTTPServer() *proxy.Server { return p.httpSrv }

// ActivateEnvelope verifies and activates env on the TLS proxy and, when
// enabled, the HTTP proxy. The returned digest is the TLS proxy's.
func (p *TLSProxy) ActivateEnvelope(env protocol.AgentPolicyEnvelope) (string, error) {
	d, err := p.srv.ActivateEnvelope(env)
	if err != nil || p.httpSrv == nil {
		return d, err
	}
	if _, err := p.httpSrv.ActivateEnvelope(env); err != nil {
		return d, fmt.Errorf("http proxy: %w", err)
	}
	return d, nil
}

// ActiveBundleSHA256 is the enforced digest only when every proxy server
// enforces the same generation (else "", which withholds helper commits).
func (p *TLSProxy) ActiveBundleSHA256() string {
	d := p.srv.ActiveBundleSHA256()
	if p.httpSrv != nil && p.httpSrv.ActiveBundleSHA256() != d {
		return ""
	}
	return d
}

func (p *TLSProxy) Healthy() error {
	if err := p.srv.Healthy(); err != nil {
		return err
	}
	if p.httpSrv != nil {
		return p.httpSrv.Healthy()
	}
	return nil
}

// Close stops the proxies.
func (p *TLSProxy) Close() error {
	if p.httpSrv != nil {
		p.httpSrv.Close()
	}
	return p.srv.Close()
}

// EvictDisallowed closes established proxy connections the active
// generation no longer allows (enforcement.evict_on_policy_change).
func (p *TLSProxy) EvictDisallowed(now time.Time) int {
	n := p.srv.EvictDisallowed(now)
	if p.httpSrv != nil {
		n += p.httpSrv.EvictDisallowed(now)
	}
	return n
}

// stats feeds the tls_proxy adapter counters.
func (p *TLSProxy) stats() (events, drops int64) {
	a, d := p.srv.Counters()
	events = a + d
	if p.httpSrv != nil {
		a, d = p.httpSrv.Counters()
		events += a + d
	}
	if p.tel != nil {
		_, drops = p.tel.Stats()
	}
	return events, drops
}

// ProxyGeneration is the proxy surface the generation coordinator drives.
type ProxyGeneration interface {
	ActivateEnvelope(protocol.AgentPolicyEnvelope) (string, error)
	ActiveBundleSHA256() string
	Healthy() error
}

// GenerationCoordinator performs the coordinated two-phase generation
// switch between the TLS proxy and exitward-nft-helper (ARCHITECTURE.md
// §4.4): stage on the helper, swap the proxy's verified bundle, and commit
// the helper only when the helper's staged bundle digest, the proxy's
// active digest and the verified envelope digest all agree. A dead proxy or
// any digest disagreement withholds the commit, so the helper keeps its
// previous ruleset or its strict bootstrap guard (fail closed).
type GenerationCoordinator struct {
	nft     *NFTClient // nil when enforcement is disabled
	proxy   ProxyGeneration
	evictor *FlowEvictor // nil unless enforcement.evict_on_policy_change

	mu        sync.RWMutex
	status    string
	lastError string
}

// NewGenerationCoordinator returns a coordinator; nft may be nil.
func NewGenerationCoordinator(nft *NFTClient, p ProxyGeneration) *GenerationCoordinator {
	return &GenerationCoordinator{nft: nft, proxy: p, status: "degraded"}
}

func (g *GenerationCoordinator) setProxy(status string, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.status, g.lastError = status, ""
	if err != nil {
		g.lastError = err.Error()
	}
}

// SetEvictor enables Phase 3D active eviction after every applied
// generation (nil disables it).
func (g *GenerationCoordinator) SetEvictor(e *FlowEvictor) { g.evictor = e }

// Reconcile runs one coordinated generation step.
func (g *GenerationCoordinator) Reconcile(ctx context.Context, src EnvelopeSource) error {
	var st *protocol.NFTHelperStatus
	var err error
	if g.nft != nil {
		if st, err = g.nft.HelperStatus(ctx); err != nil {
			g.nft.record(nil, "error", err)
			g.setProxy("degraded", fmt.Errorf("nft helper unreachable: %w", err))
			return err
		}
	}
	if herr := g.proxy.Healthy(); herr != nil {
		err = fmt.Errorf("tls proxy down; generation commit withheld: %w", herr)
		g.setProxy("error", herr)
		if g.nft != nil {
			g.nft.record(st, "degraded", err)
		}
		return err
	}
	env, ok := src.CurrentEnvelope()
	if !ok {
		err = errors.New("no current verified policy")
		g.setProxy("degraded", err)
		if g.nft != nil {
			g.nft.record(st, "degraded", err)
		}
		return err
	}
	needHelper := g.nft != nil && (st.BundleSHA256 != env.SHA256 || st.Mode == "bootstrap")
	var stage *protocol.NFTHelperStageResponse
	if needHelper {
		if stage, err = g.nft.Stage(ctx, env); err != nil {
			g.nft.record(nil, "error", err)
			g.setProxy("degraded", fmt.Errorf("nft stage failed: %w", err))
			return err
		}
	}
	if g.proxy.ActiveBundleSHA256() != env.SHA256 {
		if _, err = g.proxy.ActivateEnvelope(env); err != nil {
			err = fmt.Errorf("tls proxy refused policy generation: %w", err)
			g.setProxy("error", err)
			if g.nft != nil {
				g.nft.record(st, "degraded", errors.New("generation commit withheld: "+err.Error()))
			}
			return err
		}
	}
	proxyDigest := g.proxy.ActiveBundleSHA256()
	if proxyDigest != env.SHA256 {
		err = fmt.Errorf("tls proxy active digest %q does not match verified bundle %q", proxyDigest, env.SHA256)
		g.setProxy("error", err)
		if g.nft != nil {
			g.nft.record(st, "degraded", errors.New("generation commit withheld: digest mismatch"))
		}
		return err
	}
	if needHelper {
		if stage.BundleSHA256 != proxyDigest {
			err = errors.New("nft staged digest does not match tls proxy digest; commit withheld")
			g.setProxy("error", err)
			g.nft.record(st, "degraded", err)
			return err
		}
		if st, err = g.nft.Commit(ctx, stage); err != nil {
			g.nft.record(nil, "error", err)
			g.setProxy("degraded", fmt.Errorf("nft commit failed: %w", err))
			return err
		}
	}
	if g.nft != nil {
		g.nft.recordApplied(st)
	}
	g.setProxy("ok", nil)
	// Only after the helper committed (or confirmed) this exact generation:
	// an evicted flow can then not re-establish under the old ruleset.
	if g.evictor != nil && (g.nft == nil || (st != nil && st.Mode == "active" && st.BundleSHA256 == env.SHA256)) {
		g.evictor.Apply(ctx, env)
	}
	return nil
}

// ProxyAdapter reports the tls_proxy adapter for AgentHealth.
func (g *GenerationCoordinator) ProxyAdapter() protocol.Adapter {
	g.mu.RLock()
	a := protocol.Adapter{Name: ProxyAdapterName, Status: g.status, LastError: g.lastError}
	g.mu.RUnlock()
	if s, ok := g.proxy.(interface{ stats() (int64, int64) }); ok {
		a.EventsRead, a.Drops = s.stats()
		if a.Drops > 0 && a.Status == "ok" {
			a.Status = "degraded"
			a.LastError = "proxy telemetry queue overflow"
		}
	}
	return a
}

// Run reconciles once per interval until ctx ends.
func (g *GenerationCoordinator) Run(ctx context.Context, src EnvelopeSource, interval time.Duration, logger *slog.Logger) {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		if err := g.Reconcile(ctx, src); err != nil && ctx.Err() == nil {
			logger.Warn("policy generation reconcile failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
