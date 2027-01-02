package correlator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/dyntriage"
	"github.com/bearice/exitward/internal/eval"
	"github.com/bearice/exitward/internal/hostctx"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
	"github.com/bearice/exitward/internal/suppression"
)

type pendingRawFlow struct {
	networkID        string
	agentID          string
	sensorInstanceID string
	sensorRunID      string
	sensorFlowID     string
	host             *store.HostRecord
	flow             protocol.FlowSummary
	deltaBytesOut    int64
	deltaBytesIn     int64
	flowStartAt      time.Time
	reconcileAt      time.Time
	inserted         bool
	prevDurSec       int

	// claimed marks an entry a ReconcilePending pass is currently finalizing;
	// it stays in Engine.pendingRaw until its transaction commits. failures
	// counts this entry's own failed reconcile transactions (bounded by
	// maxPendingRawFailures; a deliberate drop is returned as an error).
	claimed  bool
	failures int
}

// maxPendingRaw bounds the DNS-grace buffer; past it flows finalize inline.
const maxPendingRaw = 4096

// maxPendingRawFailures drops a buffered flow after this many rolled-back
// reconcile attempts so one poisoned entry cannot wedge the buffer forever.
const maxPendingRawFailures = 5

// stagedRawKey carries the per-transaction DNS-grace staging buffer. Entries
// join Engine.pendingRaw only after the batch transaction commits, so a
// rolled-back (or retried) batch never leaves a buffered flow behind.
type stagedRawKey struct{}

type stagedRaw struct{ items []pendingRawFlow }

// EnrichmentEnqueuer is the optional asynchronous enricher hook.
type EnrichmentEnqueuer interface {
	Enqueue(targetType, target string, force bool) bool
}

// AnomalyExporter is the optional external anomaly export hook (e.g. CrowdSec JSONL).
type AnomalyExporter interface {
	ExportAnomaly(ctx context.Context, a ExportedAnomaly) error
}

// ExportedAnomaly is one newly raised outbound anomaly.
type ExportedAnomaly struct {
	NetworkID  string
	HostID     string
	TargetType string
	Target     string
	L4Proto    string
	DstPort    int
	Reasons    []string
	Severity   string
	Risk       int
	ReviewID   string
	ObservedAt time.Time
	Evidence   map[string]any
}

// cidrHost maps a configured static_hosts[].cidrs prefix onto its logical host.
type cidrHost struct {
	prefix netip.Prefix
	hostID string
}

type Engine struct {
	store        store.Store
	cfg          *config.ServerConfig
	networkCIDRs map[string][]netip.Prefix
	macToHost    map[string]map[string]string // network_id -> lowercase MAC -> host_id
	// cidrHosts holds the static_hosts[].cidrs YAML seed (fallback only):
	// host_cidr_bindings in the DB is authoritative and is merged on top of
	// it once per ingest batch (see cidrHostsFor).
	cidrHosts  map[string][]cidrHost // network_id -> cidr_map, most-specific first
	ignoreSIDs map[int]struct{}
	exempt     []dyntriage.CompiledExemption // static YAML triage.exempt_flows (read-only fallback)
	triageYAML dyntriage.Effective           // static YAML triage defaults
	networkIDs []string
	// tiNetworks lists networks with a read-only external decision feed
	// (crowdsec_lapi); ti_hit lookups are skipped entirely elsewhere.
	tiNetworks map[string]struct{}
	// k8sPodCIDRs holds the Kubernetes adapter's pod_cidrs allowlist per
	// network: Pod IPs are owned by k8s_pod bindings (or the cidr_map
	// fallback), never fanned out into L2/lease per-IP bindings of the node
	// MAC that forwards them.
	k8sPodCIDRs map[string][]netip.Prefix

	enricher EnrichmentEnqueuer
	exporter AnomalyExporter

	mu             sync.Mutex
	coalesced      map[flowIdentity]struct{}
	coalescedOrder []flowIdentity
	pendingRaw     []*pendingRawFlow
	pendingDropped int64 // buffered flows dropped after repeated reconcile failures

	// healthState tracks per-agent adapter health for unhealthy-transition
	// alerts (see agent_health.go).
	healthMu    sync.Mutex
	healthState map[string]map[string]adapterAlertState
}

func New(st store.Store, cfg *config.ServerConfig) *Engine {
	cidrs := make(map[string][]netip.Prefix, len(cfg.Networks))
	for _, n := range cfg.Networks {
		for _, c := range n.LocalCIDRs {
			if p, err := netip.ParsePrefix(c); err == nil {
				cidrs[n.ID] = append(cidrs[n.ID], p)
			}
		}
	}
	macMap := make(map[string]map[string]string)
	cidrHosts := make(map[string][]cidrHost)
	for _, sh := range cfg.StaticHosts {
		for _, raw := range sh.AllMACs() {
			if m, ok := domain.NormalizeUnicastMAC(raw); ok {
				if macMap[sh.NetworkID] == nil {
					macMap[sh.NetworkID] = make(map[string]string)
				}
				macMap[sh.NetworkID][m] = sh.ID
			}
		}
		for _, raw := range sh.CIDRs {
			// Config validation rejects malformed prefixes at load.
			if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
				cidrHosts[sh.NetworkID] = append(cidrHosts[sh.NetworkID], cidrHost{prefix: p.Masked(), hostID: sh.ID})
			}
		}
	}
	for nid := range cidrHosts {
		sortCIDRHosts(cidrHosts[nid])
	}
	ignoreSIDs := make(map[int]struct{}, len(cfg.Triage.IgnoreAlertSIDs))
	for _, sid := range cfg.Triage.IgnoreAlertSIDs {
		ignoreSIDs[sid] = struct{}{}
	}
	exempt := dyntriage.CompileStatic(cfg.Triage.ExemptFlows)
	netSet := map[string]struct{}{}
	for _, n := range cfg.Networks {
		netSet[n.ID] = struct{}{}
	}
	for _, a := range cfg.Agents {
		netSet[a.NetworkID] = struct{}{}
	}
	for _, h := range cfg.StaticHosts {
		netSet[h.NetworkID] = struct{}{}
	}
	nets := make([]string, 0, len(netSet))
	for id := range netSet {
		if id != "" {
			nets = append(nets, id)
		}
	}
	tiNetworks := map[string]struct{}{}
	if cfg.CrowdSecLAPI.Enabled && strings.TrimSpace(cfg.CrowdSecLAPI.NetworkID) != "" {
		tiNetworks[cfg.CrowdSecLAPI.NetworkID] = struct{}{}
	}
	k8sPodCIDRs := map[string][]netip.Prefix{}
	if cfg.Kubernetes.Enabled && strings.TrimSpace(cfg.Kubernetes.NetworkID) != "" {
		if pfx, err := cfg.Kubernetes.ParsePodCIDRs(); err == nil {
			k8sPodCIDRs[cfg.Kubernetes.NetworkID] = pfx
		}
	}
	return &Engine{
		k8sPodCIDRs:  k8sPodCIDRs,
		tiNetworks:   tiNetworks,
		store:        st,
		cfg:          cfg,
		networkCIDRs: cidrs,
		macToHost:    macMap,
		cidrHosts:    cidrHosts,
		ignoreSIDs:   ignoreSIDs,
		exempt:       exempt,
		triageYAML:   dyntriage.Defaults(cfg.Triage),
		networkIDs:   nets,
	}
}

// inK8sPodCIDR reports whether addr lies inside the Kubernetes adapter's
// pod_cidrs of networkID.
func (e *Engine) inK8sPodCIDR(networkID string, addr netip.Addr) bool {
	for _, p := range e.k8sPodCIDRs[networkID] {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// SetEnricher attaches the asynchronous enrichment queue (optional).
func (e *Engine) SetEnricher(q EnrichmentEnqueuer) { e.enricher = q }

// SetExporter attaches the external anomaly exporter (optional).
func (e *Engine) SetExporter(x AnomalyExporter) { e.exporter = x }

func (e *Engine) SeedStaticInventory(ctx context.Context) error {
	now := time.Now().UTC()
	return e.store.WithBatchTx(ctx, func(txCtx context.Context) error {
		for _, sh := range e.cfg.StaticHosts {
			var seedCtx hostctx.Context
			if sh.Context != nil {
				seedCtx = *sh.Context
				if err := hostctx.Normalize(&seedCtx); err != nil {
					return fmt.Errorf("seed host %s context: %w", sh.ID, err)
				}
			}
			h := store.HostRecord{
				ID:            sh.ID,
				NetworkID:     sh.NetworkID,
				DisplayName:   sh.DisplayName,
				Role:          sh.Role,
				Mode:          sh.Mode,
				Protected:     sh.Protected,
				AgentAutonomy: sh.AgentAutonomy,
				Notes:         sh.Notes,
				// YAML context only seeds hosts never edited at runtime
				// (UpsertHost keeps context/notes once context_version > 0).
				Context:   json.RawMessage(hostctx.Canonical(&seedCtx)),
				CreatedAt: now,
				UpdatedAt: now,
			}
			if err := e.store.UpsertHost(txCtx, h); err != nil {
				return fmt.Errorf("seed host %s: %w", sh.ID, err)
			}
			for _, ipRaw := range sh.IPs {
				addr, ok := domain.CanonicalIP(ipRaw)
				if !ok {
					return fmt.Errorf("seed host %s invalid ip %q", sh.ID, ipRaw)
				}
				err := e.store.BindHostAddress(txCtx, store.AddressBinding{
					NetworkID: sh.NetworkID,
					IP:        addr.String(),
					HostID:    sh.ID,
					MAC:       sh.MAC,
					Source:    "static_inventory",
					ValidFrom: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
				})
				if err != nil && !errors.Is(err, store.ErrOverlapBinding) {
					return fmt.Errorf("bind host %s ip %s: %w", sh.ID, addr.String(), err)
				}
			}
			// Durable MAC ownership and CIDR-mapped prefixes: insert-if-absent,
			// so operator changes are never overwritten and emptying
			// static_hosts later loses nothing.
			for _, raw := range sh.AllMACs() {
				m, ok := domain.NormalizeUnicastMAC(raw)
				if !ok {
					continue
				}
				if err := e.store.SeedHostMACAlias(txCtx, store.HostMACAlias{NetworkID: sh.NetworkID, MAC: m, HostID: sh.ID, Source: store.BindingSourceStatic}, now); err != nil {
					return fmt.Errorf("seed host %s mac %s: %w", sh.ID, m, err)
				}
			}
			for _, raw := range sh.CIDRs {
				p, err := store.NormalizeCIDR(raw)
				if err != nil {
					return fmt.Errorf("seed host %s: %w", sh.ID, err)
				}
				if err := e.store.SeedHostCIDRBinding(txCtx, store.HostCIDRBinding{NetworkID: sh.NetworkID, CIDR: p.String(), HostID: sh.ID,
					Source: store.BindingSourceStatic, CreatedAt: now, CreatedBy: "static_hosts"}); err != nil {
					return fmt.Errorf("seed host %s cidr %s: %w", sh.ID, p, err)
				}
			}
		}
		return nil
	})
}

// ProcessBatch wraps BeginIngestBatch -> process all events -> CommitIngestBatch inside
// WithBatchTx so SQLite collapses an entire batch into one atomic commit/fsync instead of
// hundreds of per-event transactions. Any transient error rolls back (or aborts) cleanly.
func (e *Engine) ProcessBatch(ctx context.Context, agent *authz.AgentPrincipal, batch *protocol.IngestBatch) (*protocol.IngestResponse, error) {
	if err := batch.Validate(e.cfg.Limits.MaxEventsPerBatch, e.cfg.Limits.MaxDNSAnswersPerEvent); err != nil {
		return nil, err
	}

	var resp *protocol.IngestResponse
	var claimed bool
	pend := &pendingEnrichments{}
	staged := &stagedRaw{}
	var healthPending *pendingHealthState
	err := e.store.WithBatchTx(ctx, func(txCtx context.Context) error {
		// DNS-grace buffering is staged per attempt and published on commit.
		staged.items = nil
		txCtx = context.WithValue(txCtx, stagedRawKey{}, staged)
		// Active suppressions are loaded lazily at most once per batch (fresh
		// for every batch, so there is no cross-batch staleness).
		txCtx = context.WithValue(txCtx, batchSuppressionsKey{}, &batchSuppressions{})
		// DB flow exemptions and per-network triage settings follow the same
		// lazy once-per-batch discipline (no per-event queries).
		txCtx = withBatchTriage(txCtx)
		// DB CIDR-mapped hosts: loaded lazily at most once per batch too, so
		// operator-created/updated CIDR hosts apply on the next batch.
		txCtx = withBatchCIDRs(txCtx)
		// Enrichment lookups are queued only after the batch commits so the
		// enricher never observes (or races) uncommitted baselines/reviews.
		pend.reset()
		txCtx = context.WithValue(txCtx, pendingEnrichKey{}, pend)
		dup, err := e.store.BeginIngestBatch(txCtx, agent.AgentID, batch.BootEpoch, batch.BatchSeq, batch.PayloadSHA256, len(batch.Events))
		if err != nil {
			return err
		}
		claimed = !dup
		healthPending = nil
		if batch.Health != nil {
			hbJSON, _ := json.Marshal(batch.Health)
			now := time.Now().UTC()
			// Compare with the previous state before the heartbeat
			// overwrites it (a restarted server seeds from the store).
			if !dup {
				hp, err := e.trackAgentHealth(txCtx, agent, batch.Health, now)
				if err != nil {
					return fmt.Errorf("track agent health: %w", err)
				}
				healthPending = hp
			}
			// Mirror the agent's reported revisions into the gateway
			// record (the store keeps the maximum seen). Agents running
			// policy sync also get the network's latest signed revision
			// as desired, so desired/installed/acked shows convergence.
			var desired int64
			if batch.Health.PolicyStatus != "" {
				if latest, err := e.store.GetLatestRevision(txCtx, agent.NetworkID); err == nil && latest != nil {
					desired = latest.Revision
				}
			}
			if err := e.store.UpsertAgentHeartbeat(txCtx, store.AgentRecord{
				ID:                agent.AgentID,
				NetworkID:         agent.NetworkID,
				Name:              agent.Name,
				Role:              agent.Role,
				DesiredRevision:   desired,
				InstalledRevision: batch.Health.InstalledRevision,
				AckedRevision:     batch.Health.AckedRevision,
				LastHeartbeatAt:   now,
				HealthJSON:        string(hbJSON),
			}); err != nil && !dup {
				return fmt.Errorf("store heartbeat: %w", err)
			}
		}
		if dup {
			resp = &protocol.IngestResponse{
				Accepted:      true,
				Duplicate:     true,
				BatchSeq:      batch.BatchSeq,
				Processed:     0,
				ServerTimeUTC: time.Now().UTC().Format(time.RFC3339),
			}
			return nil
		}

		processed := 0
		for _, ev := range batch.Events {
			if err := e.processEvent(txCtx, agent, ev); err != nil {
				return fmt.Errorf("process event %s: %w", ev.EventID, err)
			}
			processed++
		}

		if err := e.store.CommitIngestBatch(txCtx, agent.AgentID, batch.BootEpoch, batch.BatchSeq); err != nil {
			return fmt.Errorf("commit ingest batch: %w", err)
		}

		resp = &protocol.IngestResponse{
			Accepted:      true,
			Duplicate:     false,
			BatchSeq:      batch.BatchSeq,
			Processed:     processed,
			Dropped:       0,
			ServerTimeUTC: time.Now().UTC().Format(time.RFC3339),
		}
		return nil
	})
	if err != nil {
		if claimed {
			_ = e.store.AbortIngestBatch(ctx, agent.AgentID, batch.BootEpoch, batch.BatchSeq)
		}
		return nil, err
	}

	e.publishHealthState(healthPending)
	if !resp.Duplicate {
		e.publishPendingRaw(staged.items)
		e.flushEnrichments(ctx, pend)
		_ = e.ReconcilePending(ctx, time.Now().UTC())
	}

	return resp, nil
}

func (e *Engine) processEvent(ctx context.Context, agent *authz.AgentPrincipal, ev protocol.TelemetryEvent) error {
	obsAt := ev.ObservedAt
	if obsAt.IsZero() {
		obsAt = time.Now().UTC()
	}

	switch ev.Kind {
	case protocol.EventKindHostBinding:
		if ev.HostBinding == nil {
			return nil
		}
		addr, ok := domain.CanonicalIP(ev.HostBinding.IP)
		if !ok {
			return nil
		}
		mac, ok := domain.NormalizeUnicastMAC(ev.HostBinding.MAC)
		if !ok {
			return nil
		}
		// Durable MAC ownership in the DB (static_hosts seed, operator
		// assignment, or a merged-away mac-* device) wins; the in-memory
		// static_hosts map is only a fallback for unseeded MACs.
		hostID, err := e.store.LookupMACAlias(ctx, agent.NetworkID, mac)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if hostID == "" {
			if seeded := e.macToHost[agent.NetworkID][mac]; seeded != "" {
				// The static_hosts YAML map is only a fallback: a seeded host
				// an operator deleted at runtime (delete_host) must not be
				// bound to (it would violate the bindings' host FK).
				if cur, err := e.store.CurrentHost(ctx, agent.NetworkID, seeded); err == nil {
					hostID = cur.ID
				} else if !errors.Is(err, store.ErrNotFound) {
					return err
				}
			}
		}
		if ev.HostBinding.Withdrawn {
			// Close only the lease owner's open binding; never create hosts.
			owner := hostID
			if owner == "" {
				owner = MACHostID(mac)
			}
			_, err := e.store.CloseHostAddress(ctx, agent.NetworkID, addr.String(), owner, obsAt)
			return err
		}
		// Operator-declared cidr_map / host_cidr_bindings ranges (pod / VPN
		// pools) own their addresses: never fan them out into per-IP
		// bindings, not even for a MAC that is already a known host (e.g. a
		// K3s node or router forwarding pool traffic with its own MAC).
		if _, mapped, err := e.matchCIDRHost(ctx, agent.NetworkID, addr); err != nil {
			return err
		} else if mapped {
			return nil
		}
		if e.inK8sPodCIDR(agent.NetworkID, addr) {
			return nil
		}
		if hostID == "" {
			if hostID, err = e.ensureMACHost(ctx, agent.NetworkID, mac, ev.HostBinding.Hostname, obsAt); err != nil || hostID == "" {
				return err
			}
		}
		err = e.store.BindHostAddress(ctx, store.AddressBinding{
			NetworkID:            agent.NetworkID,
			IP:                   addr.String(),
			HostID:               hostID,
			MAC:                  mac,
			Source:               "observed",
			ValidFrom:            obsAt,
			SupersedeProvisional: true,
			// Suricata L2 bindings may arrive out of order (a flow record
			// backdated to flow.start after a packet record of the same
			// flow): an earlier sighting extends the owner's open binding
			// backwards instead of being ignored.
			ExtendOpenBackward: ev.HostBinding.State == suricataEtherState,
		})
		if err != nil && !errors.Is(err, store.ErrOverlapBinding) {
			return err
		}
		return nil

	case protocol.EventKindDNSObservation:
		if ev.DNS == nil {
			return nil
		}
		clientAddr, ok := domain.CanonicalIP(ev.DNS.ClientIP)
		if !ok {
			return nil
		}
		host, err := e.resolveOrRegisterHost(ctx, agent.NetworkID, clientAddr.String(), obsAt)
		if err != nil {
			return err
		}
		qname, err := domain.Normalize(ev.DNS.QName)
		if err != nil {
			return nil
		}
		cnameJSON, _ := json.Marshal(ev.DNS.CNAMEChain)
		// Answer attribution: an address is linked to qname only when its
		// owner is qname or a name in the reported CNAME chain. Records with
		// unrelated owners (injected RRs) are ignored; an empty owner (older
		// sensors) is attributed to qname.
		related := map[string]bool{qname: true}
		for _, cn := range ev.DNS.CNAMEChain {
			if n, err := domain.Normalize(cn); err == nil {
				related[n] = true
			}
		}
		if len(ev.DNS.Answers) == 0 {
			return e.store.InsertDNSObservation(ctx, store.DNSObservationRecord{
				AgentID:      agent.AgentID,
				NetworkID:    agent.NetworkID,
				HostID:       host.ID,
				ClientIP:     clientAddr.String(),
				ResolverIP:   ev.DNS.ResolverIP,
				SensorSource: ev.SensorInstanceID,
				QName:        qname,
				RRType:       ev.DNS.RRType,
				RCode:        ev.DNS.RCode,
				CNAMEJSON:    string(cnameJSON),
				DNSTTLSec:    0,
				ObservedAt:   obsAt,
				ExpiresAt:    obsAt,
			})
		}
		for _, ans := range ev.DNS.Answers {
			if ans.Owner != "" {
				if o, err := domain.Normalize(ans.Owner); err != nil || !related[o] {
					continue
				}
			}
			resAddr, ok := domain.CanonicalIP(ans.RData)
			if !ok {
				continue
			}
			ttl := ans.TTLSec
			if ttl < 0 {
				ttl = 0
			}
			if err := e.store.InsertDNSObservation(ctx, store.DNSObservationRecord{
				AgentID:      agent.AgentID,
				NetworkID:    agent.NetworkID,
				HostID:       host.ID,
				ClientIP:     clientAddr.String(),
				ResolverIP:   ev.DNS.ResolverIP,
				SensorSource: ev.SensorInstanceID,
				QName:        qname,
				RRType:       ans.RRType,
				RCode:        ev.DNS.RCode,
				ResolvedIP:   resAddr.String(),
				CNAMEJSON:    string(cnameJSON),
				DNSTTLSec:    ttl,
				ObservedAt:   obsAt,
				ExpiresAt:    obsAt.Add(time.Duration(ttl) * time.Second),
			}); err != nil {
				return err
			}
		}
		// DNS-only sightings are recorded as baselines but never raise standalone
		// first_seen reviews: the follow-up TLS/QUIC/flow sighting of the same
		// domain carries the real destination port (avoids double-counting).
		return e.recordObservation(ctx, host, "domain", qname, "udp", 53, "dns", 0, 0, 0, obsAt, false, true, nil)

	case protocol.EventKindL7Observation:
		if ev.L7 == nil {
			return nil
		}
		srcAddr, ok1 := domain.CanonicalIP(ev.L7.SrcIP)
		dstAddr, ok2 := domain.CanonicalIP(ev.L7.DstIP)
		if !ok1 || !ok2 {
			return nil
		}
		host, err := e.resolveOrRegisterHost(ctx, agent.NetworkID, srcAddr.String(), obsAt)
		if err != nil {
			return err
		}
		ctx = withReviewOrigin(ctx, reviewOrigin{srcIP: srcAddr.String(), srcPort: ev.L7.SrcPort, sensorFlowID: ev.SensorFlowID})
		l4 := config.NormalizeL4Proto(ev.L7.L4Proto)
		exempt, skipBase, err := e.matchExemptFlow(ctx, agent.NetworkID, host, l4, dstAddr, ev.L7.SrcPort, ev.L7.DstPort)
		if err != nil {
			return err
		}
		if exempt {
			if skipBase {
				return nil
			}
			// Record baseline only without raising anomaly reviews.
			rawName := ev.L7.SNI
			sigSrc := ev.L7.AppProto + "_sni"
			if ev.L7.AppProto == "http" {
				rawName = ev.L7.HTTPHost
				sigSrc = "http_host"
			}
			if norm, err := domain.Normalize(rawName); err == nil {
				return e.recordObservation(withExemptSighting(ctx), host, "domain", norm, l4, ev.L7.DstPort, sigSrc, 0, 0, 0, obsAt, false, true, nil)
			}
			return nil
		}

		rawName := ev.L7.SNI
		sigSrc := ev.L7.AppProto + "_sni"
		if ev.L7.AppProto == "http" {
			rawName = ev.L7.HTTPHost
			sigSrc = "http_host"
		}
		if idx := strings.LastIndex(rawName, ":"); idx > 0 && !strings.Contains(rawName, "]") {
			rawName = rawName[:idx]
		}

		targetType := "domain"
		target := ""
		var reasons []string
		risk := 20
		missingSNI := false
		suppress := false

		if strings.TrimSpace(rawName) == "" {
			targetType = "raw_ip"
			target = dstAddr.String()
			if ev.L7.AppProto == "tls" || ev.L7.AppProto == "quic" {
				missingSNI = true
				// QUIC Retry/0-RTT/resumption and TLS session resumption packets
				// often lack a parseable ClientHello SNI; attribute via recent
				// DNS for (network, host, dst_ip) before declaring no_sni.
				dnsRecs, err := e.store.LookupRecentDNS(ctx, agent.NetworkID, host.ID, dstAddr.String(), obsAt, 2*time.Hour)
				if err != nil {
					return err
				}
				if len(dnsRecs) > 0 {
					targetType, target, sigSrc, missingSNI = "domain", dnsRecs[0].QName, ev.L7.AppProto+"_dns_fallback", false
				}
			}
		} else if norm, err := domain.Normalize(rawName); err == nil {
			target = norm
		} else {
			targetType = "raw_ip"
			target = dstAddr.String()
			reasons = append(reasons, "sni_is_ip")
			risk = 80
		}

		if ev.SensorFlowID != "" {
			matchedDom := ""
			if targetType == "domain" {
				matchedDom = target
			}
			flowRes, err := e.store.UpsertFlowSummary(ctx, store.FlowSummaryRecord{
				AgentID:          agent.AgentID,
				SensorInstanceID: ev.SensorInstanceID,
				SensorRunID:      ev.SensorRunID,
				SensorFlowID:     ev.SensorFlowID,
				CapturePoint:     ev.CapturePoint,
				NetworkID:        agent.NetworkID,
				HostID:           host.ID,
				SrcIP:            srcAddr.String(),
				SrcPort:          ev.L7.SrcPort,
				DstIP:            dstAddr.String(),
				L4Proto:          l4,
				DstPort:          ev.L7.DstPort,
				SNI:              ev.L7.SNI,
				HTTPHost:         ev.L7.HTTPHost,
				MatchedDomain:    matchedDom,
				AppProto:         ev.L7.AppProto,
				StartedAt:        obsAt,
				EndedAt:          obsAt,
				State:            "active",
			})
			if err != nil {
				return err
			}
			// A previously attributed domain on the same flow (earlier SNI/DNS match) also resolves missing SNI.
			if missingSNI && flowRes.ExistingDomain != "" {
				if norm, err := domain.Normalize(flowRes.ExistingDomain); err == nil {
					targetType, target, sigSrc, missingSNI = "domain", norm, ev.L7.AppProto+"_flow_domain", false
				}
			}
		}

		if missingSNI {
			ts, err := e.triageSettings(ctx, agent.NetworkID)
			if err != nil {
				return err
			}
			if ev.L7.AppProto == "quic" && ts.SuppressQUICNoSNI {
				suppress = true
				sigSrc = "quic_no_sni"
			} else {
				reasons = append(reasons, "no_sni")
				risk = 75
			}
		}

		tiDomain := ""
		if targetType == "domain" {
			tiDomain = target
		}
		if err := e.checkThreatIntel(ctx, host, dstAddr, tiDomain, l4, ev.L7.DstPort, sigSrc, obsAt); err != nil {
			return err
		}

		if len(reasons) > 0 {
			sev := "high"
			evidence := map[string]any{"dst_ip": dstAddr.String(), "app_proto": ev.L7.AppProto, "ja4": ev.L7.JA4}
			if e.demoteRawIP(host, l4, ev.L7.DstPort, 0) {
				risk, sev = min(risk, demotedRawIPRisk), "medium"
				evidence["demoted_role"] = host.Role
			}
			return e.recordObservation(ctx, host, targetType, target, l4, ev.L7.DstPort, sigSrc, 0, 0, 0, obsAt, true, false, &anomalyTrigger{
				reasons:  reasons,
				risk:     risk,
				severity: sev,
				evidence: evidence,
			})
		}
		return e.recordObservation(ctx, host, targetType, target, l4, ev.L7.DstPort, sigSrc, 0, 0, 0, obsAt, false, suppress, nil)

	case protocol.EventKindFlowSummary:
		if ev.Flow == nil {
			return nil
		}
		srcAddr, ok1 := domain.CanonicalIP(ev.Flow.SrcIP)
		dstAddr, ok2 := domain.CanonicalIP(ev.Flow.DstIP)
		if !ok1 || !ok2 {
			return nil
		}
		flowStart := ev.Flow.StartedAt
		if flowStart.IsZero() {
			flowStart = obsAt
		}
		host, err := e.resolveOrRegisterHost(ctx, agent.NetworkID, srcAddr.String(), flowStart)
		if err != nil {
			return err
		}

		fl := *ev.Flow
		fl.L4Proto = config.NormalizeL4Proto(fl.L4Proto)
		exempt, skipBase, err := e.matchExemptFlow(ctx, agent.NetworkID, host, fl.L4Proto, dstAddr, fl.SrcPort, fl.DstPort)
		if err != nil {
			return err
		}
		if exempt {
			if skipBase {
				return nil
			}
			return e.recordObservation(withExemptSighting(ctx), host, "raw_ip", dstAddr.String(), fl.L4Proto, fl.DstPort, "exempt_flow", fl.BytesOut, fl.BytesIn, fl.DurationSec, flowStart, false, true, nil)
		}

		matchedDomain, dnsSignal, err := e.lookupFlowDNS(ctx, agent.NetworkID, host.ID, dstAddr.String(), flowStart)
		if err != nil {
			return err
		}

		flowID := ev.SensorFlowID
		if flowID == "" {
			flowID = ev.EventID
		}
		ctx = withReviewOrigin(ctx, reviewOrigin{srcIP: srcAddr.String(), srcPort: ev.Flow.SrcPort, sensorFlowID: flowID})
		// Phase 3D: 5-tuple / time correlation with other flow sources.
		flowEnd := ev.Flow.EndedAt
		if flowEnd.IsZero() {
			flowEnd = flowStart
		}
		peer, err := e.correlatePeers(ctx, flowIdentity{network: agent.NetworkID, agent: agent.AgentID, sensor: ev.SensorInstanceID, run: ev.SensorRunID, flow: flowID},
			srcAddr.String(), ev.Flow.SrcPort, dstAddr.String(), ev.Flow.DstPort, fl.L4Proto, flowStart, flowEnd)
		if err != nil {
			return err
		}
		appProto := ev.Flow.AppProto
		if (appProto == "" || appProto == "failed") && peer.l7Proto != "" {
			appProto = peer.l7Proto
		}
		flowRes, err := e.store.UpsertFlowSummary(ctx, store.FlowSummaryRecord{
			AgentID:          agent.AgentID,
			SensorInstanceID: ev.SensorInstanceID,
			SensorRunID:      ev.SensorRunID,
			SensorFlowID:     flowID,
			CapturePoint:     ev.CapturePoint,
			NetworkID:        agent.NetworkID,
			HostID:           host.ID,
			SrcIP:            srcAddr.String(),
			SrcPort:          ev.Flow.SrcPort,
			DstIP:            dstAddr.String(),
			L4Proto:          fl.L4Proto,
			DstPort:          ev.Flow.DstPort,
			SNI:              peer.l7SNI,
			HTTPHost:         peer.l7Host,
			MatchedDomain:    matchedDomain,
			AppProto:         appProto,
			BytesOut:         ev.Flow.BytesOut,
			BytesIn:          ev.Flow.BytesIn,
			DurationSec:      ev.Flow.DurationSec,
			StartedAt:        flowStart,
			EndedAt:          ev.Flow.EndedAt,
			State:            ev.Flow.State,
		})
		if err != nil {
			return err
		}

		if peer.coalesced {
			// Another sensor already credited this connection: stored for
			// evidence and timelines, never counted twice.
			return nil
		}
		ctx = withFlowUpload(ctx, ev.Flow.BytesOut, flowRes.DeltaBytesOut)
		if flowRes.ExistingDomain == "" && peer.l7Domain != "" {
			flowRes.ExistingDomain = peer.l7Domain
		}
		tiDomain := matchedDomain
		if flowRes.ExistingDomain != "" {
			if norm, err := domain.Normalize(flowRes.ExistingDomain); err == nil {
				tiDomain = norm
			}
		}
		if err := e.checkThreatIntel(ctx, host, dstAddr, tiDomain, fl.L4Proto, fl.DstPort, "flow", flowStart); err != nil {
			return err
		}

		// Rank direct L7 evidence (existing SNI/HTTP Host on the flow) ahead of DNS.
		if flowRes.ExistingDomain != "" {
			if norm, err := domain.Normalize(flowRes.ExistingDomain); err == nil {
				if err := e.recordObservation(ctx, host, "domain", norm, fl.L4Proto, fl.DstPort, "l7,flow", flowRes.DeltaBytesOut, flowRes.DeltaBytesIn, fl.DurationSec, flowStart, false, false, nil); err != nil {
					return err
				}
				return e.scoreBeacon(ctx, host, "domain", norm, fl.L4Proto, fl.DstPort, flowStart, fl.DurationSec, flowRes.Inserted, flowRes.PrevDurationSec)
			}
		}
		if matchedDomain != "" {
			if err := e.recordObservation(ctx, host, "domain", matchedDomain, fl.L4Proto, fl.DstPort, dnsSignal, flowRes.DeltaBytesOut, flowRes.DeltaBytesIn, fl.DurationSec, flowStart, false, false, nil); err != nil {
				return err
			}
			return e.scoreBeacon(ctx, host, "domain", matchedDomain, fl.L4Proto, fl.DstPort, flowStart, fl.DurationSec, flowRes.Inserted, flowRes.PrevDurationSec)
		}

		grace := time.Duration(e.cfg.Limits.DNSReconcileGraceSec) * time.Second
		now := time.Now().UTC()
		if grace > 0 && now.Sub(flowStart) < grace {
			p := pendingRawFlow{
				networkID:        agent.NetworkID,
				agentID:          agent.AgentID,
				sensorInstanceID: ev.SensorInstanceID,
				sensorRunID:      ev.SensorRunID,
				sensorFlowID:     flowID,
				host:             host,
				flow:             fl,
				deltaBytesOut:    flowRes.DeltaBytesOut,
				deltaBytesIn:     flowRes.DeltaBytesIn,
				flowStartAt:      flowStart,
				reconcileAt:      now.Add(grace),
				inserted:         flowRes.Inserted,
				prevDurSec:       flowRes.PrevDurationSec,
			}
			if e.bufferPendingRaw(ctx, p) {
				return nil
			}
		}
		return e.finalizeRawIPFlow(ctx, host, fl, flowRes.DeltaBytesOut, flowRes.DeltaBytesIn, flowStart, flowRes.Inserted, flowRes.PrevDurationSec)

	case protocol.EventKindExternalSignal:
		if ev.Signal == nil {
			return nil
		}
		// Defense-in-depth: skip east-west or non-public/multicast indicators for egress triage.
		indAddr, indIsIP := domain.CanonicalIP(ev.Signal.Indicator)
		if indIsIP {
			if !domain.IsPublicIP(indAddr) {
				return nil
			}
			if prefixes := e.networkCIDRs[agent.NetworkID]; len(prefixes) > 0 && domain.InAnyPrefix(indAddr, prefixes) {
				return nil
			}
		}
		// Normalize to the client -> server view: response-direction alerts
		// (src remote, dst local) key reviews and match suppressions on the
		// remote server (ip, port), never on the client's ephemeral port.
		view := e.orientSignal(agent.NetworkID, ev.Signal)
		host := e.resolveSignalHost(ctx, agent.NetworkID, view.clientIP, view.remoteIP, obsAt)
		ctx = withReviewOrigin(ctx, reviewOrigin{srcIP: view.clientIP, srcPort: view.clientPort, sensorFlowID: ev.SensorFlowID})
		hostID := ""
		if host != nil {
			hostID = host.ID
		}

		// Resolve canonical domain in strict priority order:
		// 1. Direct L7 domain carried on the signal (TLS SNI / QUIC SNI / HTTP Host / DNS qname)
		// 2. Same-flow matched domain from flow_summaries (SNI > HTTP Host > matched_domain)
		// 3. Recent DNS observation for (network, host, indicator_ip)
		// 4. Domain-valued indicator itself (e.g. IOC/TI signal with domain indicator)
		// 5. Empty (raw IP indicator fallback)
		resolvedDomain := ""
		domainSource := ""
		if strings.TrimSpace(ev.Signal.Domain) != "" {
			if norm, err := domain.Normalize(ev.Signal.Domain); err == nil {
				resolvedDomain = norm
				domainSource = strings.TrimSpace(ev.Signal.DomainSource)
				if domainSource == "" {
					domainSource = "signal_l7"
				}
			}
		}
		if resolvedDomain == "" && ev.SensorFlowID != "" {
			flowDom, err := e.store.LookupFlowDomain(ctx, agent.NetworkID, agent.AgentID, ev.SensorInstanceID, ev.SensorRunID, ev.SensorFlowID)
			if err != nil {
				return err
			}
			if flowDom != "" {
				if norm, err := domain.Normalize(domain.StripOptionalPort(flowDom)); err == nil {
					resolvedDomain = norm
					domainSource = "flow"
				}
			}
		}
		if resolvedDomain == "" && host != nil && indIsIP {
			dnsRecs, err := e.store.LookupRecentDNS(ctx, agent.NetworkID, host.ID, indAddr.String(), obsAt, 2*time.Hour)
			if err != nil {
				return err
			}
			if len(dnsRecs) > 0 {
				if norm, err := domain.Normalize(dnsRecs[0].QName); err == nil {
					resolvedDomain = norm
					domainSource = "dns"
				}
			}
		}
		if resolvedDomain == "" && !indIsIP && strings.TrimSpace(ev.Signal.Indicator) != "" {
			if norm, err := domain.Normalize(ev.Signal.Indicator); err == nil {
				resolvedDomain = norm
				domainSource = "indicator"
			}
		}

		// Suppression gate (control-plane only; never touches egress policy):
		// 1. static triage.ignore_alert_sids, 2. active signal_suppressions.
		// Suppressed signals are still persisted with suppressed_by for forensics.
		suppressedBy := ""
		var matchedSup *store.SignalSuppressionRecord
		sid, hasSID := extractSignalSID(ev.Signal)
		if hasSID {
			if _, ignored := e.ignoreSIDs[sid]; ignored {
				suppressedBy = store.SuppressedByConfigSIDs
			}
		}
		if suppressedBy == "" {
			sups, err := e.activeSuppressions(ctx, agent.NetworkID)
			if err != nil {
				return err
			}
			if len(sups) > 0 {
				var ips []string
				for _, raw := range []string{ev.Signal.Indicator, view.remoteIP} {
					if a, ok := domain.CanonicalIP(raw); ok {
						ips = append(ips, a.String())
					}
				}
				matchedSup = suppression.FirstMatch(sups, suppression.Candidate{
					Source: ev.Signal.Source, SID: sid, HasSID: hasSID, Scenario: ev.Signal.SignatureOrScenario,
					NetworkID: agent.NetworkID, Host: host, Domain: resolvedDomain, IPs: ips,
					L4Proto: ev.Signal.L4Proto, DstPort: view.remotePort,
				})
				if matchedSup != nil {
					suppressedBy = matchedSup.ID
				}
			}
		}

		rawSummary, _ := json.Marshal(ev.Signal)
		inserted, err := e.store.InsertExternalSignal(ctx, store.ExternalSignalRecord{
			AgentID:             agent.AgentID,
			SensorInstanceID:    ev.SensorInstanceID,
			SensorRunID:         ev.SensorRunID,
			SourceEventID:       ev.EventID,
			NetworkID:           agent.NetworkID,
			HostID:              hostID,
			Source:              ev.Signal.Source,
			SignalType:          ev.Signal.SignalType,
			SensorFlowID:        ev.SensorFlowID,
			Indicator:           ev.Signal.Indicator,
			Domain:              resolvedDomain,
			DomainSource:        domainSource,
			Severity:            ev.Signal.Severity,
			SignatureOrScenario: ev.Signal.SignatureOrScenario,
			RawSummaryJSON:      string(rawSummary),
			ObservedAt:          obsAt,
			SuppressedBy:        suppressedBy,
		})
		if err != nil {
			return err
		}
		if suppressedBy != "" {
			// Count each distinct signal once: duplicate deliveries do not inflate hit_count.
			if inserted && matchedSup != nil {
				if err := e.store.RecordSignalSuppressionHit(ctx, matchedSup.ID, time.Now().UTC()); err != nil {
					return err
				}
			}
			return nil
		}
		// Gate downstream review/alert creation on first insert only.
		if !inserted || host == nil || (ev.Signal.Indicator == "" && resolvedDomain == "") {
			return nil
		}
		if isExitwardProvenance(ev.Signal) {
			// Loop prevention: decisions/alerts derived from Exitward's own exports
			// are kept as evidence but never re-raised as reviews or policy input.
			return nil
		}
		risk := 50
		switch strings.ToLower(ev.Signal.Severity) {
		case "critical":
			risk = 90
		case "high":
			risk = 80
		case "medium":
			risk = 50
		case "info":
			risk = 25
		}
		evidence := map[string]any{
			"source":    ev.Signal.Source,
			"signature": ev.Signal.SignatureOrScenario,
			"category":  ev.Signal.Category,
		}
		if hasSID {
			// Lets summarize_reviews group IDS reviews by exact SID.
			evidence["sid"] = sid
		}
		// Oriented client -> server tuple (evidence only; the dedup key is
		// the review target + remote port).
		if view.clientIP != "" {
			evidence["src_ip"] = view.clientIP
		}
		if view.clientPort > 0 {
			evidence["src_port"] = view.clientPort
		}
		if view.remoteIP != "" {
			evidence["dst_ip"] = view.remoteIP
		}
		if view.remotePort > 0 {
			evidence["dst_port"] = view.remotePort
		}
		if view.responseNormalized {
			evidence["direction"] = SignalDirectionResponseNormalized
		}
		if ev.SensorFlowID != "" {
			evidence["sensor_flow_id"] = ev.SensorFlowID
		}
		targetType := "raw_ip"
		target := ev.Signal.Indicator
		if resolvedDomain != "" {
			targetType = "domain"
			target = resolvedDomain
			evidence["domain_source"] = domainSource
			if ev.Signal.Indicator != "" {
				evidence["indicator"] = ev.Signal.Indicator
			}
		}
		sev := ev.Signal.Severity
		if strings.EqualFold(sev, "critical") && !host.Protected && hasSID && e.cfg.Triage.IDSSIDNonCritical(sid, host.Role) {
			// triage.ids_noncritical_sids: an exact SID that the data
			// shows naming ordinary software (a connectivity check, apt,
			// a push service) is reviewed as high on the listed roles;
			// protected hosts keep the reported severity. (The response
			// direction is not capped: it also covers a server's answer
			// on an outbound connection, e.g. a C2 response.)
			sev, risk = "high", 80
			evidence["severity_capped_from"] = "critical"
		}
		return e.raiseReviewAndAlert(ctx, host, targetType, target, ev.Signal.L4Proto, view.remotePort, &anomalyTrigger{
			reasons:  []string{"ids_alert"},
			risk:     risk,
			severity: sev,
			evidence: evidence,
		}, obsAt)

	default:
		return nil
	}
}

type batchSuppressionsKey struct{}

// batchSuppressions caches active signal suppressions per network for the
// lifetime of one ProcessBatch call.
type batchSuppressions struct {
	byNetwork map[string][]store.SignalSuppressionRecord
}

// activeSuppressions returns the network's active suppressions, querying the
// store at most once per ingest batch.
func (e *Engine) activeSuppressions(ctx context.Context, networkID string) ([]store.SignalSuppressionRecord, error) {
	cache, _ := ctx.Value(batchSuppressionsKey{}).(*batchSuppressions)
	if cache != nil {
		if sups, ok := cache.byNetwork[networkID]; ok {
			return sups, nil
		}
	}
	sups, err := e.store.ListActiveSignalSuppressions(ctx, networkID, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if cache != nil {
		if cache.byNetwork == nil {
			cache.byNetwork = make(map[string][]store.SignalSuppressionRecord)
		}
		cache.byNetwork[networkID] = sups
	}
	return sups, nil
}

// resolveSignalHost resolves host identity using segment local_cidrs and inventory bindings
// (supporting globally routed IPv6 and RFC 5737 networks rather than RFC1918 heuristics).
func (e *Engine) resolveSignalHost(ctx context.Context, networkID, srcRaw, dstRaw string, at time.Time) *store.HostRecord {
	prefixes := e.networkCIDRs[networkID]
	for _, raw := range []string{srcRaw, dstRaw} {
		addr, ok := domain.CanonicalIP(raw)
		if !ok {
			continue
		}
		if h, err := e.resolveKnownHost(ctx, networkID, addr, at); err == nil && h != nil {
			return h
		}
		if len(prefixes) > 0 && domain.InAnyPrefix(addr, prefixes) {
			if h, err := e.resolveOrRegisterHost(ctx, networkID, addr.String(), at); err == nil {
				return h
			}
		}
	}
	return nil
}

// ReconcilePending finalizes buffered flows whose bounded DNS-lateness window has elapsed,
// backfilling flow_summaries.matched_domain when delayed DNS resolves cleanly.
func (e *Engine) ReconcilePending(ctx context.Context, now time.Time) error {
	// Claim due entries without removing them: they leave the buffer only
	// once the reconcile transaction commits, and a rolled-back pass
	// releases them for the next attempt.
	e.mu.Lock()
	var due []*pendingRawFlow
	for _, p := range e.pendingRaw {
		if !p.claimed && !now.Before(p.reconcileAt) {
			p.claimed = true
			due = append(due, p)
		}
	}
	e.mu.Unlock()

	if len(due) == 0 {
		return nil
	}

	// Fast path: all due entries in one transaction. If it fails, fall back
	// to one transaction per entry so only an entry that actually fails is
	// charged a failure; healthy peers commit independently.
	var done, dropped []*pendingRawFlow
	var errs []error
	if err := e.reconcileTx(ctx, due); err == nil {
		done = due
	} else {
		for _, entry := range due {
			if err := e.reconcileTx(ctx, []*pendingRawFlow{entry}); err != nil {
				entry.failures++
				if entry.failures >= maxPendingRawFailures {
					dropped = append(dropped, entry)
					errs = append(errs, fmt.Errorf("reconcile: dropped buffered flow %s after %d failed attempts: %w", entry.sensorFlowID, entry.failures, err))
				} else {
					errs = append(errs, err)
				}
				continue
			}
			done = append(done, entry)
		}
	}

	e.mu.Lock()
	remove := make(map[*pendingRawFlow]struct{}, len(done)+len(dropped))
	for _, p := range done {
		remove[p] = struct{}{}
	}
	for _, p := range dropped {
		remove[p] = struct{}{}
	}
	e.pendingDropped += int64(len(dropped))
	for _, p := range due {
		p.claimed = false
	}
	kept := e.pendingRaw[:0]
	for _, p := range e.pendingRaw {
		if _, ok := remove[p]; ok {
			continue
		}
		kept = append(kept, p)
	}
	for i := len(kept); i < len(e.pendingRaw); i++ {
		e.pendingRaw[i] = nil
	}
	e.pendingRaw = kept
	e.mu.Unlock()

	return errors.Join(errs...)
}

// PendingDropped is the number of buffered DNS-grace flows deliberately
// dropped after repeated reconcile failures.
func (e *Engine) PendingDropped() int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.pendingDropped
}

// reconcileTx finalizes entries in one batch transaction and publishes the
// committed side effects only after it commits.
func (e *Engine) reconcileTx(ctx context.Context, entries []*pendingRawFlow) error {
	pend := &pendingEnrichments{}
	err := e.store.WithBatchTx(ctx, func(txCtx context.Context) error {
		txCtx = withBatchTriage(txCtx)
		txCtx = withBatchCIDRs(txCtx)
		pend.reset()
		txCtx = context.WithValue(txCtx, pendingEnrichKey{}, pend)
		for _, entry := range entries {
			if err := e.reconcileOne(txCtx, *entry); err != nil {
				return fmt.Errorf("reconcile flow %s: %w", entry.sensorFlowID, err)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	e.flushEnrichments(ctx, pend)
	return nil
}

// reconcileOne finalizes one buffered flow inside the reconcile transaction.
func (e *Engine) reconcileOne(txCtx context.Context, p pendingRawFlow) error {
	dstAddr, ok := domain.CanonicalIP(p.flow.DstIP)
	if !ok {
		return nil
	}
	// The buffered owner may have been merged away while the flow
	// waited for late DNS: re-resolve to the surviving host.
	cur, err := e.store.CurrentHost(txCtx, p.networkID, p.host.ID)
	if errors.Is(err, store.ErrNotFound) {
		// The owner was deleted (delete_host) while the flow waited for
		// late DNS: drop the buffered flow instead of resurrecting
		// baselines / reviews for a host that no longer exists.
		return nil
	}
	if err != nil {
		return err
	}
	p.host = cur
	dom, dnsSignal, err := e.lookupFlowDNS(txCtx, p.networkID, p.host.ID, dstAddr.String(), p.flowStartAt)
	if err != nil {
		return err
	}
	// A late L7 sighting of the same 5-tuple from another sensor (e.g. the
	// Suricata TLS record of a conntrack flow) outranks DNS and raw_ip.
	flowEnd := p.flow.EndedAt
	if flowEnd.IsZero() {
		flowEnd = p.flowStartAt
	}
	srcIP := p.flow.SrcIP
	if a, ok := domain.CanonicalIP(srcIP); ok {
		srcIP = a.String()
	}
	txCtx = withReviewOrigin(txCtx, reviewOrigin{srcIP: srcIP, srcPort: p.flow.SrcPort, sensorFlowID: p.sensorFlowID})
	txCtx = withFlowUpload(txCtx, p.flow.BytesOut, p.deltaBytesOut)
	peer, err := e.correlatePeers(txCtx, flowIdentity{network: p.networkID, agent: p.agentID, sensor: p.sensorInstanceID, run: p.sensorRunID, flow: p.sensorFlowID},
		srcIP, p.flow.SrcPort, dstAddr.String(), p.flow.DstPort, p.flow.L4Proto, p.flowStartAt, flowEnd)
	if err != nil {
		return err
	}
	if peer.l7Domain != "" {
		if err := e.checkThreatIntel(txCtx, p.host, dstAddr, peer.l7Domain, p.flow.L4Proto, p.flow.DstPort, "l7,flow", p.flowStartAt); err != nil {
			return err
		}
		if err := e.store.UpdateFlowMatchedDomain(txCtx, p.networkID, p.agentID, p.sensorInstanceID, p.sensorRunID, p.sensorFlowID, peer.l7Domain); err != nil {
			return err
		}
		if err := e.recordObservation(txCtx, p.host, "domain", peer.l7Domain, p.flow.L4Proto, p.flow.DstPort, "l7,flow", p.deltaBytesOut, p.deltaBytesIn, p.flow.DurationSec, p.flowStartAt, false, false, nil); err != nil {
			return err
		}
		return e.scoreBeacon(txCtx, p.host, "domain", peer.l7Domain, p.flow.L4Proto, p.flow.DstPort, p.flowStartAt, p.flow.DurationSec, p.inserted, p.prevDurSec)
	}
	if dom == "" {
		return e.finalizeRawIPFlow(txCtx, p.host, p.flow, p.deltaBytesOut, p.deltaBytesIn, p.flowStartAt, p.inserted, p.prevDurSec)
	}
	// Late DNS may reveal a domain-scoped TI decision the IP-only
	// check at ingest could not see.
	if err := e.checkThreatIntel(txCtx, p.host, dstAddr, dom, p.flow.L4Proto, p.flow.DstPort, dnsSignal, p.flowStartAt); err != nil {
		return err
	}
	if err := e.store.UpdateFlowMatchedDomain(txCtx, p.networkID, p.agentID, p.sensorInstanceID, p.sensorRunID, p.sensorFlowID, dom); err != nil {
		return err
	}
	if err := e.recordObservation(txCtx, p.host, "domain", dom, p.flow.L4Proto, p.flow.DstPort, dnsSignal, p.deltaBytesOut, p.deltaBytesIn, p.flow.DurationSec, p.flowStartAt, false, false, nil); err != nil {
		return err
	}
	return e.scoreBeacon(txCtx, p.host, "domain", dom, p.flow.L4Proto, p.flow.DstPort, p.flowStartAt, p.flow.DurationSec, p.inserted, p.prevDurSec)
}

// bufferPendingRaw defers a raw-IP flow for late DNS. Inside a batch the
// entry is staged on the transaction and published only after commit; it
// reports false when the bounded buffer is full (finalize inline instead).
func (e *Engine) bufferPendingRaw(ctx context.Context, p pendingRawFlow) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, staging := ctx.Value(stagedRawKey{}).(*stagedRaw)
	used := len(e.pendingRaw)
	if staging {
		used += len(st.items)
	}
	if used >= maxPendingRaw {
		return false
	}
	if staging {
		st.items = append(st.items, p)
		return true
	}
	cp := p
	e.pendingRaw = append(e.pendingRaw, &cp)
	return true
}

// lookupFlowDNS attributes a flow to the domain the host resolved to ip
// with an answer still within its TTL ("dns,flow"). Expired answers never
// attribute a flow (see staleDNSHint).
func (e *Engine) lookupFlowDNS(ctx context.Context, networkID, hostID, ip string, at time.Time) (string, string, error) {
	recs, err := e.store.LookupRecentDNS(ctx, networkID, hostID, ip, at, 2*time.Hour)
	if err != nil || len(recs) == 0 {
		return "", "", err
	}
	return recs[0].QName, "dns,flow", nil
}

// staleDNSHint returns the newest name the same host resolved to ip within
// triage.dns_stale_attribution_sec before at whose TTL has expired, or "".
// Clients keep using cached or pooled answers past short TTLs, so the name
// is a useful hint for the operator, but it is not proof: it is never used
// as the flow's target, baseline, or to match a suppression, exemption or
// allow rule.
func (e *Engine) staleDNSHint(ctx context.Context, host *store.HostRecord, ip string, at time.Time) (string, error) {
	stale := e.cfg.Triage.DNSStaleAttribution()
	if stale <= 0 {
		return "", nil
	}
	recs, err := e.store.LookupStaleDNS(ctx, host.NetworkID, host.ID, ip, at, stale)
	if err != nil || len(recs) == 0 {
		return "", err
	}
	return recs[0].QName, nil
}

// publishPendingRaw moves committed staged DNS-grace entries into the buffer.
func (e *Engine) publishPendingRaw(items []pendingRawFlow) {
	if len(items) == 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range items {
		cp := items[i]
		e.pendingRaw = append(e.pendingRaw, &cp)
	}
}

const (
	// maxSYNPacketBytes bounds one SYN on the wire: IPv6 (40) + TCP with full
	// options (40) + an Ethernet header (14) when the sensor counts it.
	maxSYNPacketBytes = 94
	// maxUnansweredSYNBytes bounds the outbound bytes of an unanswered connect
	// when the sensor gives no packet counts (Suricata EVE): Linux sends at most
	// 1+tcp_syn_retries(6) SYNs, so 7 IPv6 SYNs of 80 B, plus headroom. A flow
	// that sent more than this with no reply carried something other than SYN
	// retries and stays visible.
	maxUnansweredSYNBytes = 600
)

// isRejectedTCPProbe reports TCP flows that never carried application data:
// unanswered SYN retries (zero reply bytes, instant or timing out after the
// SYN retry schedule) and firewall-rejected attempts answered by a single RST
// (typically 54-60 B in, a few SYNs out, 0s duration).
func isRejectedTCPProbe(fl protocol.FlowSummary) bool {
	if !strings.EqualFold(fl.L4Proto, "tcp") {
		return false
	}
	if fl.BytesIn == 0 && fl.PacketsIn == 0 {
		return isUnansweredSYN(fl)
	}
	if fl.DurationSec != 0 {
		return false
	}
	return fl.BytesIn <= 80 && fl.BytesOut <= 320
}

// isUnansweredSYN reports a TCP flow with no reply whose outbound traffic is
// consistent with SYN retries only. With no reply the handshake never
// completed, but a flow that still shows payload-sized outbound traffic (an
// asymmetric capture, or data sent without any answer) is not treated as an
// unanswered SYN and keeps raising reviews.
func isUnansweredSYN(fl protocol.FlowSummary) bool {
	switch strings.ToUpper(fl.TCPState) {
	case "", "NONE", "SYN_SENT", "CLOSE":
	default:
		// Conntrack saw the connection progress past the SYN.
		return false
	}
	if fl.PacketsOut > 0 {
		return fl.BytesOut <= fl.PacketsOut*maxSYNPacketBytes
	}
	return fl.BytesOut <= maxUnansweredSYNBytes
}

func (e *Engine) finalizeRawIPFlow(ctx context.Context, host *store.HostRecord, fl protocol.FlowSummary, deltaOut, deltaIn int64, flowStart time.Time, inserted bool, prevDurSec int) error {
	dstAddr, ok := domain.CanonicalIP(fl.DstIP)
	if !ok {
		return nil
	}
	ts, err := e.triageSettings(ctx, host.NetworkID)
	if err != nil {
		return err
	}
	risk := 75
	sev := "high"
	demoted := false
	bytesOut := max(fl.BytesOut, deltaOut)
	hint, err := e.staleDNSHint(ctx, host, dstAddr.String(), flowStart)
	if err != nil {
		return err
	}
	hintDemoted := false
	if nonRoutableDst(dstAddr) {
		// Limited broadcast, multicast and link-local destinations never
		// leave the local segment (DHCP, mDNS, SSDP): not egress.
		return e.recordObservation(ctx, host, "raw_ip", dstAddr.String(), fl.L4Proto, fl.DstPort, "flow_only", deltaOut, deltaIn, fl.DurationSec, flowStart, false, true, nil)
	}
	// A deny is actionable even when the flow would otherwise be suppressed by
	// a dst_domains exemption, as an unanswered probe, or as a low-risk
	// infrastructure protocol.
	rules, err := e.activeEvalRules(ctx, host.NetworkID)
	if err != nil {
		return err
	}
	q := observationQuery(host, "raw_ip", dstAddr.String(), fl.L4Proto, fl.DstPort)
	dec := eval.Evaluate(q, rules)
	denied := dec.Verdict == "deny" && dec.MatchedRuleID != ""
	if !denied {
		if exempt, skipBase, err := e.matchVerifiedNameExemption(ctx, host, fl, dstAddr, flowStart); err != nil {
			return err
		} else if exempt {
			// Preserve large_upload detection even on dst_domains-exempted flows
			// (for both skip_baseline values). beacon_suspected is intentionally
			// skipped here because periodic gateway reconnects (e.g. Discord ~41s)
			// trigger beacon_suspected on raw-IP flows; explicit denies above,
			// IDS signals, and TI hits remain unaffected.
			existed, err := e.store.BaselineExists(ctx, host.NetworkID, host.ID, "raw_ip", dstAddr.String(), fl.L4Proto, fl.DstPort)
			if err != nil {
				return err
			}
			if !skipBase {
				if err := e.recordObservation(withExemptSighting(ctx), host, "raw_ip", dstAddr.String(), fl.L4Proto, fl.DstPort, "exempt_flow", deltaOut, deltaIn, fl.DurationSec, flowStart, false, true, nil); err != nil {
					return err
				}
			}
			return e.checkLargeUploadTo(ctx, host, "raw_ip", dstAddr.String(), fl.L4Proto, fl.DstPort, existed, flowStart)
		}
	}
	if host.Protected || e.cfg.Triage.RawIPCritical(host.Role, fl.L4Proto, fl.DstPort) {
		risk = 90
		sev = "critical"
	} else if e.demoteRawIP(host, fl.L4Proto, fl.DstPort, bytesOut) {
		risk, sev, demoted = demotedRawIPRisk, "medium", true
	} else if hint != "" {
		if hintDemoted, err = e.staleHintDemotes(ctx, host, hint, fl.L4Proto, fl.DstPort, bytesOut); err != nil {
			return err
		}
		if hintDemoted {
			risk, sev = demotedRawIPRisk, "medium"
		}
	}
	if !denied && ts.SuppressZeroReplyRawIP && isRejectedTCPProbe(fl) {
		// Unanswered SYN retries and firewall-rejected (single RST) TCP attempts never
		// complete a handshake and cannot carry SNI; skip high-risk raw_ip reviews.
		return nil
	}
	if !denied && ts.IsLowRiskRawIPPort(fl.L4Proto, fl.DstPort) {
		// Infrastructure protocols like NTP (udp/123) or ICMP ping are recorded in baselines
		// without escalating to raw_ip or first_seen alerts.
		return e.recordObservation(ctx, host, "raw_ip", dstAddr.String(), fl.L4Proto, fl.DstPort, "flow_only", deltaOut, deltaIn, fl.DurationSec, flowStart, false, true, nil)
	}
	if err := e.recordObservation(ctx, host, "raw_ip", dstAddr.String(), fl.L4Proto, fl.DstPort, "flow_only", deltaOut, deltaIn, fl.DurationSec, flowStart, true, false, &anomalyTrigger{
		reasons:  []string{"raw_ip"},
		risk:     risk,
		severity: sev,
		evidence: rawIPEvidence(dstAddr.String(), fl, demoted, host.Role, hint, hintDemoted),
	}); err != nil {
		return err
	}
	return e.scoreBeacon(ctx, host, "raw_ip", dstAddr.String(), fl.L4Proto, fl.DstPort, flowStart, fl.DurationSec, inserted, prevDurSec)
}

// limitedBroadcast is 255.255.255.255.
var limitedBroadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// nonRoutableDst reports destinations that cannot leave the local segment.
func nonRoutableDst(a netip.Addr) bool {
	a = a.Unmap()
	return a == limitedBroadcast || a.IsMulticast() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsUnspecified()
}

// demotedRawIPRisk is the risk score of a demoted raw-IP-only finding.
const demotedRawIPRisk = 60

// demoteRawIP reports whether a raw-IP-only finding (raw_ip, sni_is_ip,
// no_sni) from host to proto/port is scored medium instead of high: the
// host's role is in triage.raw_ip_demote_roles, the port is an ordinary one
// for that role (triage.raw_ip_demote_ports), the host is not protected,
// and it sent fewer than triage.raw_ip_demote_max_bytes_out bytes on the
// flow (bytesOut 0 when unknown). Mobile and workstation hosts reach many
// addresses from names resolved outside the gateway's view (app HTTPDNS,
// iCloud Private Relay), so raw_ip to a web port says little there; a raw
// IP on an unusual port (reverse shell, C2) stays high. The review is
// still raised, and IDS, TI, beacon, policy and newly-registered-domain
// findings keep their own severity.
func (e *Engine) demoteRawIP(host *store.HostRecord, proto string, port int, bytesOut int64) bool {
	if host == nil || host.Protected || !e.cfg.Triage.DemotesRawIP(host.Role) {
		return false
	}
	if !e.cfg.Triage.RawIPDemotesPort(host.Role, proto, port) {
		return false
	}
	return bytesOut < e.cfg.Triage.RawIPDemoteUploadBytes()
}

// staleHintDemotes reports whether an expired DNS name (staleDNSHint) may
// lower a raw_ip finding to medium: only for an unprotected workstation or
// mobile host in triage.raw_ip_demote_roles, under the upload threshold,
// that already has a baseline for that name on the same protocol and port
// (it has talked to that service before, by name).
func (e *Engine) staleHintDemotes(ctx context.Context, host *store.HostRecord, name, proto string, port int, bytesOut int64) (bool, error) {
	if host == nil || host.Protected || (host.Role != "workstation" && host.Role != "mobile") || !e.cfg.Triage.DemotesRawIP(host.Role) {
		return false, nil
	}
	if bytesOut >= e.cfg.Triage.RawIPDemoteUploadBytes() {
		return false, nil
	}
	return e.store.BaselineExists(ctx, host.NetworkID, host.ID, "domain", name, proto, port)
}

func rawIPEvidence(dst string, fl protocol.FlowSummary, demoted bool, role, staleName string, staleDemoted bool) map[string]any {
	ev := map[string]any{
		"dst_ip":       dst,
		"dst_port":     fl.DstPort,
		"l4_proto":     fl.L4Proto,
		"bytes_out":    fl.BytesOut,
		"bytes_in":     fl.BytesIn,
		"duration_sec": fl.DurationSec,
	}
	if demoted {
		ev["demoted_role"] = role
	}
	if staleName != "" {
		// Hint only: never a target, baseline or rule match.
		ev["dns_stale_name"] = staleName
		if staleDemoted {
			ev["dns_stale_demoted"] = true
		}
	}
	return ev
}

// matchExemptFlow combines static YAML triage.exempt_flows (first) with the
// network's active DB flow_exemptions (loaded at most once per batch).
// dstIP is the zero Addr when the destination IP is unknown; dst_cidrs-scoped
// exemptions then never match.
func (e *Engine) matchExemptFlow(ctx context.Context, networkID string, host *store.HostRecord, proto string, dstIP netip.Addr, srcPort, dstPort int) (bool, bool, error) {
	if ce, ok := dyntriage.FirstMatch(e.exempt, networkID, host, proto, dstIP, srcPort, dstPort); ok {
		return true, ce.SkipBaseline, nil
	}
	dbRules, err := e.activeExemptions(ctx, networkID)
	if err != nil {
		return false, false, err
	}
	if ce, ok := dyntriage.FirstMatch(dbRules, networkID, host, proto, dstIP, srcPort, dstPort); ok {
		return true, ce.SkipBaseline, nil
	}
	return false, false, nil
}

// matchVerifiedNameExemption reports whether a name-scoped DB exemption
// (dst_domains) covers this raw-IP flow: its scope, protocol, ports and
// optional prefixes match, and the same host reached the same address over
// the same protocol and port by one of its names (SNI, HTTP Host or in-TTL
// DNS recorded on an earlier flow) within dyntriage.VerifiedNameWindow
// before flowStart. Expired DNS answers alone never prove a name.
func (e *Engine) matchVerifiedNameExemption(ctx context.Context, host *store.HostRecord, fl protocol.FlowSummary, dst netip.Addr, flowStart time.Time) (bool, bool, error) {
	rules, err := e.activeExemptions(ctx, host.NetworkID)
	if err != nil {
		return false, false, err
	}
	cands := dyntriage.NameCandidates(rules, host.NetworkID, host, fl.L4Proto, dst, fl.SrcPort, fl.DstPort)
	if len(cands) == 0 {
		return false, false, nil
	}
	// +5s upper bound tolerates small clock skew / batch reordering between a
	// TLS handshake and a simultaneous raw-IP reconnect.
	names, err := e.store.RecentFlowNames(ctx, host.NetworkID, host.ID, dst.String(), config.NormalizeL4Proto(fl.L4Proto), fl.DstPort,
		flowStart.Add(-dyntriage.VerifiedNameWindow), flowStart.Add(5*time.Second))
	if err != nil {
		return false, false, err
	}
	for _, raw := range names {
		name, err := domain.Normalize(raw)
		if err != nil {
			continue
		}
		for _, ce := range cands {
			if ce.MatchesName(name) {
				return true, ce.SkipBaseline, nil
			}
		}
	}
	return false, false, nil
}

func intSliceContains(list []int, target int) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}

// matchCIDRHost returns the most-specific CIDR-mapped owner of addr
// (host_cidr_bindings merged over the static_hosts YAML seed).
func (e *Engine) matchCIDRHost(ctx context.Context, networkID string, addr netip.Addr) (string, bool, error) {
	list, err := e.cidrHostsFor(ctx, networkID)
	if err != nil {
		return "", false, err
	}
	for _, ch := range list {
		if ch.prefix.Contains(addr) {
			return ch.hostID, true, nil
		}
	}
	return "", false, nil
}

func sortCIDRHosts(list []cidrHost) {
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].prefix.Bits() != list[j].prefix.Bits() {
			return list[i].prefix.Bits() > list[j].prefix.Bits()
		}
		if c := list[i].prefix.Addr().Compare(list[j].prefix.Addr()); c != 0 {
			return c < 0
		}
		return list[i].hostID < list[j].hostID
	})
}

type batchCIDRsKey struct{}

// batchCIDRs caches each network's merged CIDR host list for one batch.
type batchCIDRs struct {
	byNetwork map[string][]cidrHost
}

func withBatchCIDRs(ctx context.Context) context.Context {
	return context.WithValue(ctx, batchCIDRsKey{}, &batchCIDRs{})
}

// cidrHostsFor returns the network's CIDR-mapped hosts, longest prefix
// first: DB host_cidr_bindings (authoritative on an exact prefix) merged with
// the static_hosts YAML seed. The DB is queried at most once per batch.
func (e *Engine) cidrHostsFor(ctx context.Context, networkID string) ([]cidrHost, error) {
	cache, _ := ctx.Value(batchCIDRsKey{}).(*batchCIDRs)
	if cache != nil {
		if list, ok := cache.byNetwork[networkID]; ok {
			return list, nil
		}
	}
	rows, err := e.store.ListHostCIDRBindings(ctx, networkID)
	if err != nil {
		return nil, err
	}
	seen := make(map[netip.Prefix]bool, len(rows))
	list := make([]cidrHost, 0, len(rows)+len(e.cidrHosts[networkID]))
	for _, b := range rows {
		p, err := store.NormalizeCIDR(b.CIDR)
		if err != nil || seen[p] {
			continue
		}
		seen[p] = true
		list = append(list, cidrHost{prefix: p, hostID: b.HostID})
	}
	for _, ch := range e.cidrHosts[networkID] {
		if !seen[ch.prefix] {
			seen[ch.prefix] = true
			list = append(list, ch)
		}
	}
	sortCIDRHosts(list)
	if cache != nil {
		if cache.byNetwork == nil {
			cache.byNetwork = make(map[string][]cidrHost)
		}
		cache.byNetwork[networkID] = list
	}
	return list, nil
}

// resolveCIDRHost attributes addr to its cidr_map host in memory (no per-IP
// bindings). Returns nil, nil when no prefix matches.
func (e *Engine) resolveCIDRHost(ctx context.Context, networkID string, addr netip.Addr) (*store.HostRecord, error) {
	hostID, ok, err := e.matchCIDRHost(ctx, networkID, addr)
	if err != nil || !ok {
		return nil, err
	}
	h, err := e.store.GetHost(ctx, networkID, hostID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	return h, err
}

// suricataEtherState is the host_binding State of the agent's synthetic
// Suricata eve-log.ethernet bindings (suricata.EtherBindingState).
const suricataEtherState = "suricata_ether"

// MACHostID is the stable inventory host ID for an unconfigured LAN MAC.
func MACHostID(mac string) string {
	return config.MACHostPrefix + strings.ReplaceAll(strings.ToLower(mac), ":", "")
}

// DefaultMACHostName is the display name of a mac-* host without a DHCP name.
func DefaultMACHostName(mac string) string { return "Device " + mac }

// ensureMACHost creates the mac-* host for an unconfigured MAC (or refreshes
// its auto/DHCP-owned display name) and returns its ID ("" if mac is unusable).
func (e *Engine) ensureMACHost(ctx context.Context, networkID, mac, rawHostname string, obsAt time.Time) (string, error) {
	if _, ok := domain.NormalizeUnicastMAC(mac); !ok {
		return "", nil
	}
	id := MACHostID(mac)
	hostname, hasName := protocol.SanitizeHostname(rawHostname)
	rec := store.HostRecord{
		ID:            id,
		NetworkID:     networkID,
		DisplayName:   DefaultMACHostName(mac),
		Role:          "unknown",
		Mode:          "observe",
		AgentAutonomy: "suggest_only",
		NameSource:    "auto",
		CreatedAt:     obsAt,
		UpdatedAt:     obsAt,
	}
	if hasName {
		rec.DisplayName, rec.NameSource = hostname, "dhcp"
	}
	created, err := e.store.EnsureObservedHost(ctx, rec)
	if err != nil {
		return "", err
	}
	if !created && hasName {
		if _, err := e.store.SetObservedHostName(ctx, networkID, id, hostname, time.Now().UTC()); err != nil {
			return "", err
		}
	}
	return id, nil
}

func extractSignalSID(sig *protocol.ExternalSignal) (int, bool) {
	if sig == nil {
		return 0, false
	}
	if sig.Metadata != nil {
		if raw := strings.TrimSpace(sig.Metadata["sid"]); raw != "" {
			if v, err := strconv.Atoi(raw); err == nil {
				return v, true
			}
		}
	}
	s := strings.TrimSpace(sig.SignatureOrScenario)
	if strings.HasPrefix(s, "SID:") {
		rest := strings.TrimPrefix(s, "SID:")
		fields := strings.Fields(rest)
		if len(fields) > 0 {
			if v, err := strconv.Atoi(fields[0]); err == nil {
				return v, true
			}
		}
	}
	return 0, false
}

type anomalyTrigger struct {
	reasons  []string
	risk     int
	severity string
	evidence map[string]any
}

type exemptSightingKey struct{}

// withExemptSighting marks a recordObservation call as a sighting that
// matched a baseline-only flow exemption (the baseline stays exempt_only
// unless an eligible sighting of the same key occurs).
func withExemptSighting(ctx context.Context) context.Context {
	return context.WithValue(ctx, exemptSightingKey{}, true)
}

func isExemptSighting(ctx context.Context) bool {
	v, _ := ctx.Value(exemptSightingKey{}).(bool)
	return v
}

func (e *Engine) recordObservation(ctx context.Context, host *store.HostRecord, targetType, target, proto string, port int, signalSource string, bytesOut, bytesIn int64, durSec int, obsAt time.Time, forceReview, suppressReview bool, trig *anomalyTrigger) error {
	if proto == "" {
		proto = "tcp"
	}
	if durSec > 0 {
		ctx = withSightingEnd(ctx, obsAt.Add(time.Duration(durSec)*time.Second))
	}

	// Only apply new-baseline cardinality ceiling to genuinely new baseline keys so
	// existing baselines and critical escalations are never suppressed.
	exists, err := e.store.BaselineExists(ctx, host.NetworkID, host.ID, targetType, target, proto, port)
	if err != nil {
		return err
	}
	if !exists {
		recentNew, err := e.store.CountNewBaselinesSince(ctx, host.NetworkID, host.ID, time.Now().UTC().Add(-1*time.Hour))
		if err != nil {
			return err
		}
		if recentNew >= e.cfg.Limits.MaxNewBaselinesPerHostHour {
			if !suppressReview && !isExemptSighting(ctx) && !(signalSource == "dns" && proto == "udp" && port == 53) {
				rules, err := e.activeEvalRules(ctx, host.NetworkID)
				if err != nil {
					return err
				}
				if denied := policyDenyTrigger(eval.Evaluate(observationQuery(host, targetType, target, proto, port), rules), trig, signalSource, observationETLD(targetType, target)); denied != nil {
					return e.raiseReviewAndAlert(ctx, host, targetType, target, proto, port, denied, obsAt)
				}
			}
			// The large-upload check runs before the cap: a host that has
			// just contacted hundreds of new destinations must not hide a
			// large upload to one more behind the overflow alert.
			if err := e.checkLargeUploadTo(ctx, host, targetType, target, proto, port, false, obsAt); err != nil {
				return err
			}
			if forceReview && trig != nil && trig.severity == "critical" {
				// Still surface critical anomalies even under cardinality cap.
				return e.raiseReviewAndAlert(ctx, host, targetType, target, proto, port, trig, obsAt)
			}
			return e.recordOverflow(ctx, host, target, obsAt)
		}
	}

	etld := observationETLD(targetType, target)
	isNew, err := e.store.UpsertBaseline(ctx, store.BaselineRecord{
		NetworkID:          host.NetworkID,
		HostID:             host.ID,
		TargetType:         targetType,
		Target:             target,
		ETLDPlusOne:        etld,
		L4Proto:            proto,
		DstPort:            port,
		SignalSources:      signalSource,
		FirstSeen:          obsAt,
		LastSeen:           obsAt,
		HitCount:           1,
		BytesOutTotal:      bytesOut,
		BytesInTotal:       bytesIn,
		MaxFlowDurationSec: durSec,
		ExemptOnly:         isExemptSighting(ctx),
	})
	if err != nil {
		return err
	}
	if err := e.checkLargeUploadTo(ctx, host, targetType, target, proto, port, exists, obsAt); err != nil {
		return err
	}

	if suppressReview {
		return nil
	}
	if isNew && targetType == "domain" {
		// Newly registered domain detection must not depend on a first_seen
		// review existing (observe hosts suppress those): queue an async RDAP
		// age check for every new domain baseline. The enricher queue is
		// bounded and non-blocking and its cache is keyed by registrable
		// domain, so hot bursts drop instead of stalling ingest.
		e.enqueueEnrichment(ctx, targetType, target)
	}
	if !isExemptSighting(ctx) && !(signalSource == "dns" && proto == "udp" && port == 53) {
		rules, err := e.activeEvalRules(ctx, host.NetworkID)
		if err != nil {
			return err
		}
		q := observationQuery(host, targetType, target, proto, port)
		dec := eval.Evaluate(q, rules)
		if denied := policyDenyTrigger(dec, trig, signalSource, etld); denied != nil {
			return e.raiseReviewAndAlert(ctx, host, targetType, target, proto, port, denied, obsAt)
		}
		if host.Mode == "warn" || host.Mode == "enforce_whitelist" {
			q.Host.Mode = "enforce_whitelist"
			strict := eval.Evaluate(q, rules)
			if strict.Verdict == "allow" {
				if forceReview && trig != nil {
					return e.raiseReviewAndAlert(ctx, host, targetType, target, proto, port, trig, obsAt)
				}
				return nil
			}
			if forceReview && trig != nil {
				trig.reasons = appendReason(trig.reasons, "unapproved_egress")
				if trig.evidence == nil {
					trig.evidence = map[string]any{}
				}
				trig.evidence["would_block"] = true
				return e.raiseReviewAndAlert(ctx, host, targetType, target, proto, port, trig, obsAt)
			}
			stateVersion, err := e.policyStateVersion(ctx, host.NetworkID)
			if err != nil {
				return err
			}
			if !isNew {
				quiet, err := e.unapprovedReviewAlreadyHandled(ctx, host, targetType, target, proto, port, stateVersion)
				if err != nil {
					return err
				}
				if quiet {
					return nil
				}
			}
			reasons := []string{"unapproved_egress"}
			if isNew {
				reasons = append(reasons, "first_seen")
			}
			risk, sev := 65, "medium"
			if host.Protected || host.Role == "infra" || host.Role == "iot" {
				risk, sev = 75, "high"
			}
			return e.raiseReviewAndAlert(ctx, host, targetType, target, proto, port, &anomalyTrigger{reasons: reasons, risk: risk, severity: sev, evidence: map[string]any{"would_block": true, "policy_verdict": "deny", "host_mode": host.Mode, "signal": signalSource, "etld_plus_one": etld, "policy_state_version": stateVersion}}, obsAt)
		}
	}
	if forceReview && trig != nil {
		return e.raiseReviewAndAlert(ctx, host, targetType, target, proto, port, trig, obsAt)
	}
	ts, err := e.triageSettings(ctx, host.NetworkID)
	if err != nil {
		return err
	}
	if isNew && host.Mode == "observe" && !ts.ReviewFirstSeenInObserve {
		// observe mode is visibility-only: new destinations are baselined silently.
		// Deterministic anomalies (raw_ip, no_sni, ids_alert, beacon, overflow) still raise.
		return nil
	}
	if isNew && (host.Protected || host.Role == "infra" || host.Role == "iot" || host.Mode == "warn") {
		sev := "info"
		risk := 35
		if host.Role == "infra" || host.Role == "iot" {
			sev = "high"
			risk = 75
		} else if host.Protected {
			sev = "medium"
			risk = 50
		}
		return e.raiseReviewAndAlert(ctx, host, targetType, target, proto, port, &anomalyTrigger{
			reasons:  []string{"first_seen"},
			risk:     risk,
			severity: sev,
			evidence: map[string]any{"signal": signalSource, "etld_plus_one": etld},
		}, obsAt)
	}
	return nil
}

func appendReason(reasons []string, reason string) []string {
	for _, r := range reasons {
		if r == reason {
			return reasons
		}
	}
	return append(reasons, reason)
}

func observationETLD(targetType, target string) string {
	if targetType == "domain" {
		return domain.ETLDPlusOne(target)
	}
	return ""
}

func observationQuery(host *store.HostRecord, targetType, target, proto string, port int) eval.Query {
	return eval.Query{Host: eval.HostContext{ID: host.ID, NetworkID: host.NetworkID, Role: host.Role, Mode: host.Mode, Protected: host.Protected}, TargetType: targetType, Target: target, L4Proto: proto, DstPort: port, Now: time.Now().UTC()}
}

func policyDenyTrigger(dec eval.Decision, trig *anomalyTrigger, signalSource, etld string) *anomalyTrigger {
	if dec.Verdict != "deny" || dec.MatchedRuleID == "" {
		return nil
	}
	if trig == nil {
		trig = &anomalyTrigger{}
	}
	trig.reasons = appendReason(trig.reasons, "policy_denied")
	if trig.risk < 90 {
		trig.risk = 90
	}
	if severityRank(trig.severity) < severityRank("high") {
		trig.severity = "high"
	}
	if trig.evidence == nil {
		trig.evidence = map[string]any{}
	}
	trig.evidence["matched_rule_id"] = dec.MatchedRuleID
	trig.evidence["matched_scope"] = dec.MatchedScope
	trig.evidence["policy_verdict"] = "deny"
	if _, ok := trig.evidence["signal"]; !ok {
		trig.evidence["signal"] = signalSource
	}
	if _, ok := trig.evidence["etld_plus_one"]; !ok {
		trig.evidence["etld_plus_one"] = etld
	}
	return trig
}

func (e *Engine) recordOverflow(ctx context.Context, host *store.HostRecord, sampleTarget string, obsAt time.Time) error {
	return e.raiseReviewAndAlert(ctx, host, "domain", overflowTarget, "any", 0, &anomalyTrigger{
		reasons:  []string{"cardinality_overflow"},
		risk:     85,
		severity: "high",
		evidence: map[string]any{"sample_target": sampleTarget, "note": "per-host hourly baseline cap reached"},
	}, obsAt)
}

func (e *Engine) raiseReviewAndAlert(ctx context.Context, host *store.HostRecord, targetType, target, proto string, port int, trig *anomalyTrigger, obsAt time.Time) error {
	if target != overflowTarget && trig.severity != "critical" && !slices.Contains(trig.reasons, "policy_denied") {
		activeCnt, err := e.store.CountActiveReviews(ctx, host.NetworkID, host.ID)
		if err != nil {
			return err
		}
		if activeCnt >= e.cfg.Limits.MaxActiveReviewsPerHost {
			// The cap bounds review creation only: an existing active
			// review for this exact key still receives updates.
			exists, err := e.activeReviewExists(ctx, host, targetType, target, proto, port)
			if err != nil {
				return err
			}
			if !exists {
				return e.recordOverflow(ctx, host, target, obsAt)
			}
		}
	}
	if target != overflowTarget {
		// src_ip / src_port / sensor_flow_id of the originating connection
		// (evidence only; never part of the dedup key).
		trig.evidence = originEvidence(ctx, trig.evidence)
	}
	evBytes, _ := json.Marshal(trig.evidence)
	digest := store.SHA256Hex(evBytes)
	created, item, err := e.store.UpsertActiveReview(ctx, store.ReviewItemRecord{
		NetworkID:      host.NetworkID,
		HostID:         host.ID,
		TargetType:     targetType,
		Target:         target,
		L4Proto:        proto,
		DstPort:        port,
		TriggerReasons: trig.reasons,
		Status:         "needs_human",
		RiskScore:      trig.risk,
		EvidenceDigest: digest,
		EvidenceJSON:   string(evBytes),
		CreatedAt:      obsAt,
		UpdatedAt:      obsAt,
	})
	if err != nil {
		return err
	}
	if created {
		e.afterReviewCreated(ctx, host, targetType, target, proto, port, trig, item, obsAt)
	}
	if !created && trig.severity != "critical" && trig.severity != "high" {
		return nil
	}
	return e.enqueueReviewAlert(ctx, host, targetType, target, proto, port, trig, item, evBytes, obsAt)
}

// activeReviewExists reports whether host already has an active review for
// the exact (target_type, target, l4_proto, dst_port) key.
func (e *Engine) activeReviewExists(ctx context.Context, host *store.HostRecord, targetType, target, proto string, port int) (bool, error) {
	// Query the complete active-review key so the check can never be
	// truncated by a page limit (at most one active review per key).
	items, err := e.store.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{host.NetworkID}, HostID: host.ID,
		Target: target, TargetType: targetType, L4Proto: &proto, DstPort: &port, ActiveOnly: true, Limit: 10})
	if err != nil {
		return false, err
	}
	for _, it := range items {
		if it.Target == target && it.TargetType == targetType && it.L4Proto == proto && it.DstPort == port && store.IsActiveReviewStatus(it.Status) {
			return true, nil
		}
	}
	return false, nil
}

// A dismissed unapproved destination remains quiet until the desired policy
// changes. Explicit deny and forced anomaly reviews are handled separately.
func (e *Engine) unapprovedReviewAlreadyHandled(ctx context.Context, host *store.HostRecord, targetType, target, proto string, port int, stateVersion int64) (bool, error) {
	items, err := e.store.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{host.NetworkID}, HostID: host.ID,
		Target: target, TargetType: targetType, L4Proto: &proto, DstPort: &port, Order: store.ReviewOrderNewest, Limit: 1})
	if err != nil || len(items) == 0 {
		return false, err
	}
	item := items[0]
	if store.IsActiveReviewStatus(item.Status) {
		return true, nil
	}
	if !slices.Contains(item.TriggerReasons, "unapproved_egress") {
		return false, nil
	}
	var evidence struct {
		PolicyStateVersion *int64 `json:"policy_state_version"`
	}
	if json.Unmarshal([]byte(item.EvidenceJSON), &evidence) != nil || evidence.PolicyStateVersion == nil {
		return true, nil // older reviews cannot safely be associated with a policy version
	}
	return *evidence.PolicyStateVersion == stateVersion, nil
}

// enqueueReviewAlert queues the (deduplicated) notification for a review
// raised or escalated by trig.
func (e *Engine) enqueueReviewAlert(ctx context.Context, host *store.HostRecord, targetType, target, proto string, port int, trig *anomalyTrigger, review *store.ReviewItemRecord, evBytes []byte, obsAt time.Time) error {
	if severityRank(trig.severity) < severityRank(e.cfg.Notifications.MinSeverity) {
		return nil
	}
	reviewID := review.ID
	var dedupKey string
	// The overflow review stands for many different destinations: it keeps
	// the hourly bucket so a host flooding new targets mails every hour.
	if window := e.cfg.Notifications.ReviewRealert(); window > 0 && target != overflowTarget {
		dedupKey = reviewAlertDedupKey(review, trig, window, sightingTime(ctx, obsAt))
	} else {
		bucket := obsAt.UTC().Unix() / int64(max(e.cfg.Notifications.DedupWindowSec, 60))
		dedupKey = fmt.Sprintf("%s:%s:%s:%s:%d:%s:%d", host.NetworkID, host.ID, target, proto, port, strings.Join(trig.reasons, "+"), bucket)
	}
	title := fmt.Sprintf("[Exitward][%s] %s -> %s (%s)", strings.ToUpper(trig.severity), host.DisplayName, target, strings.Join(trig.reasons, ", "))
	body := fmt.Sprintf("Network: %s\nHost: %s (%s, role=%s, protected=%v)\nTarget: %s (%s %s/%d)\nReasons: %s\nRisk: %d/100\nEvidence: %s\n",
		host.NetworkID, host.DisplayName, host.ID, host.Role, host.Protected,
		target, targetType, proto, port, strings.Join(trig.reasons, ", "), trig.risk, string(evBytes))
	if name, _ := trig.evidence["dns_stale_name"].(string); name != "" {
		body += fmt.Sprintf("DNS hint: the host resolved %s to this address earlier (answer expired, not verified; not used for matching)\n", name)
	}
	status := "pending"
	if n := e.cfg.Notifications; n.HoldsReviewAlerts() {
		if rule := n.DigestHostRuleFor(host.ID, trig.reasons, evidenceSID(trig.evidence), proto, port); rule != nil {
			// Held for the daily digest whatever the severity (an operator's
			// host-scoped choice); the review itself is unchanged.
			status = "held"
			body += fmt.Sprintf("Digest: held by a notifications.digest.host_rules entry for %s (%s)\n", rule.Host, rule.Note)
		}
	}
	_, err := e.store.EnqueueAlert(ctx, store.AlertOutboxRecord{
		NetworkID:    host.NetworkID,
		ReviewItemID: reviewID,
		DedupKey:     dedupKey,
		Severity:     trig.severity,
		Title:        title,
		Body:         body,
		Status:       status,
		NextAttempt:  time.Now().UTC(),
	})
	return err
}

// evidenceSID returns the IDS SID recorded in a trigger's evidence (0 if
// none).
func evidenceSID(ev map[string]any) int {
	switch v := ev["sid"].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case json.Number:
		n, _ := v.Int64()
		return int(n)
	}
	return 0
}

// overflowTarget is the target of the per-host cardinality overflow review.
const overflowTarget = "__cardinality_overflow__"

// sightingEndKey carries the time a long-lived connection was last seen
// (flow start + duration) to the alert dedup key.
type sightingEndKey struct{}

// withSightingEnd records when the current observation was last seen.
func withSightingEnd(ctx context.Context, t time.Time) context.Context {
	return context.WithValue(ctx, sightingEndKey{}, t)
}

// sightingTime is the later of obsAt and the recorded sighting end, so a
// connection open for days reaches the next re-alert window although its
// observations all carry the flow's start time.
func sightingTime(ctx context.Context, obsAt time.Time) time.Time {
	if t, ok := ctx.Value(sightingEndKey{}).(time.Time); ok && t.After(obsAt) {
		return t
	}
	return obsAt
}

// flowUploadKey carries a connection's cumulative outbound bytes before and
// after the current update to recordObservation (large_upload).
type flowUploadKey struct{}

type flowUpload struct{ prev, cur int64 }

func withFlowUpload(ctx context.Context, cur, delta int64) context.Context {
	return context.WithValue(ctx, flowUploadKey{}, flowUpload{prev: max(cur-delta, 0), cur: cur})
}

// checkLargeUploadTo runs checkLargeUpload for destinations that can reach
// the internet (not broadcast, multicast or link-local).
func (e *Engine) checkLargeUploadTo(ctx context.Context, host *store.HostRecord, targetType, target, proto string, port int, existed bool, obsAt time.Time) error {
	if a, err := netip.ParseAddr(target); targetType == "raw_ip" && err == nil && nonRoutableDst(a) {
		return nil
	}
	return e.checkLargeUpload(ctx, host, targetType, target, proto, port, existed, obsAt)
}

// checkLargeUpload raises a critical large_upload finding when this update
// takes the connection across triage.large_upload_bytes and the host had
// no baseline for the destination before the connection started.
func (e *Engine) checkLargeUpload(ctx context.Context, host *store.HostRecord, targetType, target, proto string, port int, existed bool, obsAt time.Time) error {
	thr := e.cfg.Triage.LargeUpload()
	fu, ok := ctx.Value(flowUploadKey{}).(flowUpload)
	if thr <= 0 || !ok || fu.cur < thr || fu.prev >= thr || isExemptSighting(ctx) {
		return nil
	}
	if existed {
		first, found, err := e.store.BaselineFirstSeen(ctx, host.NetworkID, host.ID, targetType, target, proto, port)
		if err != nil {
			return err
		}
		if found && first.Before(obsAt) {
			return nil // known destination before this connection
		}
	}
	return e.raiseReviewAndAlert(ctx, host, targetType, target, proto, port, &anomalyTrigger{
		reasons:  []string{"large_upload"},
		risk:     90,
		severity: "critical",
		evidence: map[string]any{"bytes_out": fu.cur, "large_upload_bytes": thr, "note": "large upload to a destination new to this host"},
	}, obsAt)
}

// weakReviewReasons are findings that describe how a connection looked
// (no name, first sighting, not yet approved) rather than new evidence of
// harm. Repeats of them on one review collapse into one alert per re-alert
// window; every other reason (ids_alert per SID, ti_hit, policy_denied,
// beacon_suspected, newly_registered_domain, ...) is a distinct signal.
var weakReviewReasons = map[string]bool{
	"raw_ip": true, "sni_is_ip": true, "no_sni": true, "first_seen": true, "unapproved_egress": true,
}

// reviewAlertDedupKey is the alert_outbox dedup key under
// notifications.review_realert_sec: one alert per (review item, severity,
// strong signal set) per window counted from the review's creation. An
// ongoing connection therefore mails once, not every hour; the same
// connection raising raw_ip, sni_is_ip and no_sni mails once; a higher
// severity, a new IDS SID, a TI match or a policy deny mails at once; a
// review dismissed and raised again is a new item and mails at once.
func reviewAlertDedupKey(review *store.ReviewItemRecord, trig *anomalyTrigger, window time.Duration, obsAt time.Time) string {
	var strong []string
	for _, r := range trig.reasons {
		if weakReviewReasons[r] {
			continue
		}
		if r == "ids_alert" {
			if sid, ok := trig.evidence["sid"]; ok {
				r = fmt.Sprintf("ids_alert/%v", sid)
			} else if sig, _ := trig.evidence["signature"].(string); sig != "" {
				// Signals without a SID (CrowdSec scenarios, other
				// sources) are told apart by signature / scenario.
				r = "ids_alert/sig-" + store.SHA256Hex([]byte(sig))[:12]
			}
		}
		strong = append(strong, r)
	}
	slices.Sort(strong)
	epoch := int64(0)
	if !review.CreatedAt.IsZero() {
		if age := obsAt.Sub(review.CreatedAt); age > 0 {
			epoch = int64(age / window)
		}
	}
	return fmt.Sprintf("review:%s:%s:%s:%d", review.ID, strings.ToLower(trig.severity), strings.Join(strong, "+"), epoch)
}

// resolveKnownHost applies identity precedence for addr at time at:
// an authoritative exact binding (static, named or mac-*) beats the
// longest-prefix cidr_map owner, which beats a provisional unknown-* binding.
// Returns nil, nil when nothing claims addr.
func (e *Engine) resolveKnownHost(ctx context.Context, networkID string, addr netip.Addr, at time.Time) (*store.HostRecord, error) {
	h, err := e.store.ResolveHostAt(ctx, networkID, addr.String(), at)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if h != nil && !strings.HasPrefix(h.ID, config.UnknownHostPrefix) {
		return h, nil
	}
	ch, err := e.resolveCIDRHost(ctx, networkID, addr)
	if err != nil {
		return nil, err
	}
	if ch != nil {
		return ch, nil
	}
	return h, nil
}

func (e *Engine) resolveOrRegisterHost(ctx context.Context, networkID, ip string, at time.Time) (*store.HostRecord, error) {
	if addr, ok := domain.CanonicalIP(ip); ok {
		h, err := e.resolveKnownHost(ctx, networkID, addr, at)
		if err != nil {
			return nil, err
		}
		if h != nil {
			return h, nil
		}
	} else {
		h, err := e.store.ResolveHostAt(ctx, networkID, ip, at)
		if err == nil {
			return h, nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
	}
	safeID := config.UnknownHostPrefix + strings.NewReplacer(":", "_", ".", "_").Replace(ip)
	rec := store.HostRecord{
		ID:            safeID,
		NetworkID:     networkID,
		DisplayName:   "Observed " + ip,
		Role:          "unknown",
		Mode:          "observe",
		Protected:     false,
		AgentAutonomy: "suggest_only",
		NameSource:    "auto",
		CreatedAt:     at,
		UpdatedAt:     at,
	}
	// Insert-if-absent: never clobber an operator rename of a re-observed host.
	created, err := e.store.EnsureObservedHost(ctx, rec)
	if err != nil {
		return nil, err
	}
	if !created {
		if cur, err := e.store.GetHost(ctx, networkID, safeID); err == nil {
			rec = *cur
		}
	}
	if err := e.store.BindHostAddress(ctx, store.AddressBinding{
		NetworkID: networkID,
		IP:        ip,
		HostID:    safeID,
		Source:    "observed",
		ValidFrom: at,
	}); err != nil && !errors.Is(err, store.ErrOverlapBinding) {
		return nil, err
	}
	return &rec, nil
}

func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

// checkThreatIntel raises a ti_hit review when dst (or its attributed domain)
// matches an active read-only external decision (CrowdSec LAPI). It is a
// no-op for networks without a decision feed. ti_hit reviews never create,
// alter, or publish policy rules or revisions.
func (e *Engine) checkThreatIntel(ctx context.Context, host *store.HostRecord, dst netip.Addr, dom, proto string, port int, signal string, obsAt time.Time) error {
	if host == nil || len(e.tiNetworks) == 0 {
		return nil
	}
	if _, ok := e.tiNetworks[host.NetworkID]; !ok {
		return nil
	}
	decs, err := e.store.MatchExternalDecisions(ctx, host.NetworkID, dst.String(), dom, time.Now().UTC())
	if err != nil {
		return err
	}
	if len(decs) == 0 {
		return nil
	}
	matched := make([]map[string]any, 0, min(len(decs), 5))
	domainHit := false
	for i, d := range decs {
		if d.Scope == store.ExternalScopeDomain {
			domainHit = true
		}
		if i < 5 {
			matched = append(matched, map[string]any{
				"source_instance": d.SourceInstance,
				"decision_id":     d.DecisionID,
				"origin":          d.Origin,
				"scenario":        d.Scenario,
				"scope":           d.Scope,
				"value":           d.Value,
				"type":            d.DecisionType,
			})
		}
	}
	targetType, target := "raw_ip", dst.String()
	if dom != "" {
		targetType, target = "domain", dom
	}
	// A threat-intelligence match is critical on every host except an
	// unprotected container: containers here are P2P nodes (a Tor relay,
	// an Ethereum client) whose peers are on blocklists by design (41
	// matches on 12-30 from one such container); theirs go to the digest.
	risk, sev := 95, "critical"
	if !host.Protected && host.Role == "container" {
		risk, sev = 85, "high"
	}
	evidence := map[string]any{
		"dst_ip":     dst.String(),
		"signal":     signal,
		"decisions":  matched,
		"match_kind": "ip",
	}
	if domainHit {
		evidence["match_kind"] = "domain"
	}
	if proto == "" {
		proto = "tcp"
	}
	return e.raiseReviewAndAlert(ctx, host, targetType, target, proto, port, &anomalyTrigger{
		reasons:  []string{"ti_hit"},
		risk:     risk,
		severity: sev,
		evidence: evidence,
	}, obsAt)
}
