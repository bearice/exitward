package correlator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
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
}

type Engine struct {
	store        store.Store
	cfg          *config.ServerConfig
	networkCIDRs map[string][]netip.Prefix

	mu         sync.Mutex
	pendingRaw []pendingRawFlow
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
	return &Engine{
		store:        st,
		cfg:          cfg,
		networkCIDRs: cidrs,
	}
}

func (e *Engine) SeedStaticInventory(ctx context.Context) error {
	now := time.Now().UTC()
	for _, sh := range e.cfg.StaticHosts {
		h := store.HostRecord{
			ID:            sh.ID,
			NetworkID:     sh.NetworkID,
			DisplayName:   sh.DisplayName,
			Role:          sh.Role,
			Mode:          sh.Mode,
			Protected:     sh.Protected,
			AgentAutonomy: sh.AgentAutonomy,
			Notes:         sh.Notes,
			CreatedAt:     now,
			UpdatedAt:     now,
		}
		if err := e.store.UpsertHost(ctx, h); err != nil {
			return fmt.Errorf("seed host %s: %w", sh.ID, err)
		}
		for _, ipRaw := range sh.IPs {
			addr, ok := domain.CanonicalIP(ipRaw)
			if !ok {
				return fmt.Errorf("seed host %s invalid ip %q", sh.ID, ipRaw)
			}
			err := e.store.BindHostAddress(ctx, store.AddressBinding{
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
	}
	return nil
}

// ProcessBatch uses BeginIngestBatch -> process all events -> CommitIngestBatch.
// Any transient store error aborts the claim and returns an error so the server replies 5xx
// and the agent retries safely without losing data.
func (e *Engine) ProcessBatch(ctx context.Context, agent *authz.AgentPrincipal, batch *protocol.IngestBatch) (*protocol.IngestResponse, error) {
	if err := batch.Validate(e.cfg.Limits.MaxEventsPerBatch, e.cfg.Limits.MaxDNSAnswersPerEvent); err != nil {
		return nil, err
	}

	dup, err := e.store.BeginIngestBatch(ctx, agent.AgentID, batch.BootEpoch, batch.BatchSeq, batch.PayloadSHA256, len(batch.Events))
	if err != nil {
		return nil, err
	}
	if batch.Health != nil {
		hbJSON, _ := json.Marshal(batch.Health)
		if err := e.store.UpsertAgentHeartbeat(ctx, store.AgentRecord{
			ID:              agent.AgentID,
			NetworkID:       agent.NetworkID,
			Name:            agent.Name,
			Role:            agent.Role,
			LastHeartbeatAt: time.Now().UTC(),
			HealthJSON:      string(hbJSON),
		}); err != nil && !dup {
			_ = e.store.AbortIngestBatch(ctx, agent.AgentID, batch.BootEpoch, batch.BatchSeq)
			return nil, fmt.Errorf("store heartbeat: %w", err)
		}
	}
	if dup {
		return &protocol.IngestResponse{
			Accepted:      true,
			Duplicate:     true,
			BatchSeq:      batch.BatchSeq,
			Processed:     0,
			ServerTimeUTC: time.Now().UTC().Format(time.RFC3339),
		}, nil
	}

	processed := 0
	for _, ev := range batch.Events {
		if err := e.processEvent(ctx, agent, ev); err != nil {
			_ = e.store.AbortIngestBatch(ctx, agent.AgentID, batch.BootEpoch, batch.BatchSeq)
			return nil, fmt.Errorf("process event %s: %w", ev.EventID, err)
		}
		processed++
	}

	if err := e.store.CommitIngestBatch(ctx, agent.AgentID, batch.BootEpoch, batch.BatchSeq); err != nil {
		return nil, fmt.Errorf("commit ingest batch: %w", err)
	}

	_ = e.ReconcilePending(ctx, time.Now().UTC())

	return &protocol.IngestResponse{
		Accepted:      true,
		Duplicate:     false,
		BatchSeq:      batch.BatchSeq,
		Processed:     processed,
		Dropped:       0,
		ServerTimeUTC: time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func (e *Engine) processEvent(ctx context.Context, agent *authz.AgentPrincipal, ev protocol.TelemetryEvent) error {
	obsAt := ev.ObservedAt
	if obsAt.IsZero() {
		obsAt = time.Now().UTC()
	}

	switch ev.Kind {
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
		return e.recordObservation(ctx, host, "domain", qname, "udp", 53, "dns", 0, 0, 0, obsAt, false, nil)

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

		if strings.TrimSpace(rawName) == "" {
			targetType = "raw_ip"
			target = dstAddr.String()
			if ev.L7.AppProto == "tls" || ev.L7.AppProto == "quic" {
				reasons = append(reasons, "no_sni")
				risk = 75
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
			if _, err := e.store.UpsertFlowSummary(ctx, store.FlowSummaryRecord{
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
				L4Proto:          ev.L7.L4Proto,
				DstPort:          ev.L7.DstPort,
				SNI:              ev.L7.SNI,
				HTTPHost:         ev.L7.HTTPHost,
				MatchedDomain:    matchedDom,
				AppProto:         ev.L7.AppProto,
				StartedAt:        obsAt,
				EndedAt:          obsAt,
				State:            "active",
			}); err != nil {
				return err
			}
		}

		if len(reasons) > 0 {
			return e.recordObservation(ctx, host, targetType, target, ev.L7.L4Proto, ev.L7.DstPort, sigSrc, 0, 0, 0, obsAt, true, &anomalyTrigger{
				reasons:  reasons,
				risk:     risk,
				severity: "high",
				evidence: map[string]any{"dst_ip": dstAddr.String(), "app_proto": ev.L7.AppProto, "ja4": ev.L7.JA4},
			})
		}
		return e.recordObservation(ctx, host, targetType, target, ev.L7.L4Proto, ev.L7.DstPort, sigSrc, 0, 0, 0, obsAt, false, nil)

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

		dnsRecs, err := e.store.LookupRecentDNS(ctx, agent.NetworkID, host.ID, dstAddr.String(), flowStart, 2*time.Hour)
		if err != nil {
			return err
		}
		matchedDomain := ""
		if len(dnsRecs) > 0 {
			matchedDomain = dnsRecs[0].QName
		}

		flowID := ev.SensorFlowID
		if flowID == "" {
			flowID = ev.EventID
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
			L4Proto:          ev.Flow.L4Proto,
			DstPort:          ev.Flow.DstPort,
			MatchedDomain:    matchedDomain,
			AppProto:         ev.Flow.AppProto,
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

		// Rank direct L7 evidence (existing SNI/HTTP Host on the flow) ahead of DNS.
		if flowRes.ExistingDomain != "" {
			if norm, err := domain.Normalize(flowRes.ExistingDomain); err == nil {
				return e.recordObservation(ctx, host, "domain", norm, ev.Flow.L4Proto, ev.Flow.DstPort, "l7,flow", flowRes.DeltaBytesOut, flowRes.DeltaBytesIn, ev.Flow.DurationSec, flowStart, false, nil)
			}
		}
		if matchedDomain != "" {
			return e.recordObservation(ctx, host, "domain", matchedDomain, ev.Flow.L4Proto, ev.Flow.DstPort, "dns,flow", flowRes.DeltaBytesOut, flowRes.DeltaBytesIn, ev.Flow.DurationSec, flowStart, false, nil)
		}

		grace := time.Duration(e.cfg.Limits.DNSReconcileGraceSec) * time.Second
		now := time.Now().UTC()
		if grace > 0 && now.Sub(flowStart) < grace {
			e.mu.Lock()
			if len(e.pendingRaw) < 4096 {
				e.pendingRaw = append(e.pendingRaw, pendingRawFlow{
					networkID:        agent.NetworkID,
					agentID:          agent.AgentID,
					sensorInstanceID: ev.SensorInstanceID,
					sensorRunID:      ev.SensorRunID,
					sensorFlowID:     flowID,
					host:             host,
					flow:             *ev.Flow,
					deltaBytesOut:    flowRes.DeltaBytesOut,
					deltaBytesIn:     flowRes.DeltaBytesIn,
					flowStartAt:      flowStart,
					reconcileAt:      now.Add(grace),
				})
				e.mu.Unlock()
				return nil
			}
			e.mu.Unlock()
		}
		return e.finalizeRawIPFlow(ctx, host, *ev.Flow, flowRes.DeltaBytesOut, flowRes.DeltaBytesIn, flowStart)

	case protocol.EventKindExternalSignal:
		if ev.Signal == nil {
			return nil
		}
		host := e.resolveSignalHost(ctx, agent.NetworkID, ev.Signal.SrcIP, ev.Signal.DstIP, obsAt)
		hostID := ""
		if host != nil {
			hostID = host.ID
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
			Severity:            ev.Signal.Severity,
			SignatureOrScenario: ev.Signal.SignatureOrScenario,
			RawSummaryJSON:      string(rawSummary),
			ObservedAt:          obsAt,
		})
		if err != nil {
			return err
		}
		// Gate downstream review/alert creation on first insert only.
		if !inserted || host == nil || ev.Signal.Indicator == "" {
			return nil
		}
		risk := 70
		if ev.Signal.Severity == "critical" {
			risk = 95
		} else if ev.Signal.Severity == "high" {
			risk = 85
		}
		targetType := "raw_ip"
		target := ev.Signal.Indicator
		if norm, err := domain.Normalize(ev.Signal.Indicator); err == nil {
			targetType = "domain"
			target = norm
		}
		return e.raiseReviewAndAlert(ctx, host, targetType, target, ev.Signal.L4Proto, ev.Signal.DstPort, &anomalyTrigger{
			reasons:  []string{"ids_alert"},
			risk:     risk,
			severity: ev.Signal.Severity,
			evidence: map[string]any{
				"source":    ev.Signal.Source,
				"signature": ev.Signal.SignatureOrScenario,
				"category":  ev.Signal.Category,
			},
		}, obsAt)

	default:
		return nil
	}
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
		if h, err := e.store.ResolveHostAt(ctx, networkID, addr.String(), at); err == nil {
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
	e.mu.Lock()
	var due []pendingRawFlow
	var remaining []pendingRawFlow
	for _, p := range e.pendingRaw {
		if !now.Before(p.reconcileAt) {
			due = append(due, p)
		} else {
			remaining = append(remaining, p)
		}
	}
	e.pendingRaw = remaining
	e.mu.Unlock()

	var firstErr error
	for _, p := range due {
		dstAddr, ok := domain.CanonicalIP(p.flow.DstIP)
		if !ok {
			continue
		}
		dnsRecs, err := e.store.LookupRecentDNS(ctx, p.networkID, p.host.ID, dstAddr.String(), p.flowStartAt, 2*time.Hour)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if len(dnsRecs) > 0 {
			dom := dnsRecs[0].QName
			if err := e.store.UpdateFlowMatchedDomain(ctx, p.networkID, p.agentID, p.sensorInstanceID, p.sensorRunID, p.sensorFlowID, dom); err != nil && firstErr == nil {
				firstErr = err
			}
			if err := e.recordObservation(ctx, p.host, "domain", dom, p.flow.L4Proto, p.flow.DstPort, "dns,flow", p.deltaBytesOut, p.deltaBytesIn, p.flow.DurationSec, p.flowStartAt, false, nil); err != nil && firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := e.finalizeRawIPFlow(ctx, p.host, p.flow, p.deltaBytesOut, p.deltaBytesIn, p.flowStartAt); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (e *Engine) finalizeRawIPFlow(ctx context.Context, host *store.HostRecord, fl protocol.FlowSummary, deltaOut, deltaIn int64, flowStart time.Time) error {
	dstAddr, ok := domain.CanonicalIP(fl.DstIP)
	if !ok {
		return nil
	}
	risk := 75
	sev := "high"
	if host.Protected || host.Role == "server" || host.Role == "infra" || host.Role == "iot" {
		risk = 90
		sev = "critical"
	}
	return e.recordObservation(ctx, host, "raw_ip", dstAddr.String(), fl.L4Proto, fl.DstPort, "flow_only", deltaOut, deltaIn, fl.DurationSec, flowStart, true, &anomalyTrigger{
		reasons:  []string{"raw_ip"},
		risk:     risk,
		severity: sev,
		evidence: map[string]any{
			"dst_ip":       dstAddr.String(),
			"dst_port":     fl.DstPort,
			"l4_proto":     fl.L4Proto,
			"bytes_out":    fl.BytesOut,
			"duration_sec": fl.DurationSec,
		},
	})
}

type anomalyTrigger struct {
	reasons  []string
	risk     int
	severity string
	evidence map[string]any
}

func (e *Engine) recordObservation(ctx context.Context, host *store.HostRecord, targetType, target, proto string, port int, signalSource string, bytesOut, bytesIn int64, durSec int, obsAt time.Time, forceReview bool, trig *anomalyTrigger) error {
	if proto == "" {
		proto = "tcp"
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
			if forceReview && trig != nil && trig.severity == "critical" {
				// Still surface critical anomalies even under cardinality cap.
				return e.raiseReviewAndAlert(ctx, host, targetType, target, proto, port, trig, obsAt)
			}
			return e.recordOverflow(ctx, host, target, obsAt)
		}
	}

	etld := ""
	if targetType == "domain" {
		etld = domain.ETLDPlusOne(target)
	}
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
	})
	if err != nil {
		return err
	}

	if forceReview && trig != nil {
		return e.raiseReviewAndAlert(ctx, host, targetType, target, proto, port, trig, obsAt)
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

func (e *Engine) recordOverflow(ctx context.Context, host *store.HostRecord, sampleTarget string, obsAt time.Time) error {
	return e.raiseReviewAndAlert(ctx, host, "domain", "__cardinality_overflow__", "any", 0, &anomalyTrigger{
		reasons:  []string{"cardinality_overflow"},
		risk:     85,
		severity: "high",
		evidence: map[string]any{"sample_target": sampleTarget, "note": "per-host hourly baseline cap reached"},
	}, obsAt)
}

func (e *Engine) raiseReviewAndAlert(ctx context.Context, host *store.HostRecord, targetType, target, proto string, port int, trig *anomalyTrigger, obsAt time.Time) error {
	if target != "__cardinality_overflow__" && trig.severity != "critical" {
		activeCnt, err := e.store.CountActiveReviews(ctx, host.NetworkID, host.ID)
		if err != nil {
			return err
		}
		if activeCnt >= e.cfg.Limits.MaxActiveReviewsPerHost {
			return e.recordOverflow(ctx, host, target, obsAt)
		}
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
	if !created && trig.severity != "critical" && trig.severity != "high" {
		return nil
	}
	if severityRank(trig.severity) < severityRank(e.cfg.Notifications.MinSeverity) {
		return nil
	}
	bucket := obsAt.UTC().Unix() / int64(max(e.cfg.Notifications.DedupWindowSec, 60))
	dedupKey := fmt.Sprintf("%s:%s:%s:%s:%d:%s:%d", host.NetworkID, host.ID, target, proto, port, strings.Join(trig.reasons, "+"), bucket)
	title := fmt.Sprintf("[Exitward][%s] %s -> %s (%s)", strings.ToUpper(trig.severity), host.DisplayName, target, strings.Join(trig.reasons, ", "))
	body := fmt.Sprintf("Network: %s\nHost: %s (%s, role=%s, protected=%v)\nTarget: %s (%s %s/%d)\nReasons: %s\nRisk: %d/100\nEvidence: %s\n",
		host.NetworkID, host.DisplayName, host.ID, host.Role, host.Protected,
		target, targetType, proto, port, strings.Join(trig.reasons, ", "), trig.risk, string(evBytes))
	_, err = e.store.EnqueueAlert(ctx, store.AlertOutboxRecord{
		NetworkID:    host.NetworkID,
		ReviewItemID: item.ID,
		DedupKey:     dedupKey,
		Severity:     trig.severity,
		Title:        title,
		Body:         body,
		NextAttempt:  time.Now().UTC(),
	})
	return err
}

func (e *Engine) resolveOrRegisterHost(ctx context.Context, networkID, ip string, at time.Time) (*store.HostRecord, error) {
	h, err := e.store.ResolveHostAt(ctx, networkID, ip, at)
	if err == nil {
		return h, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	safeID := "unknown-" + strings.NewReplacer(":", "_", ".", "_").Replace(ip)
	rec := store.HostRecord{
		ID:            safeID,
		NetworkID:     networkID,
		DisplayName:   "Observed " + ip,
		Role:          "unknown",
		Mode:          "observe",
		Protected:     false,
		AgentAutonomy: "suggest_only",
		CreatedAt:     at,
		UpdatedAt:     at,
	}
	if err := e.store.UpsertHost(ctx, rec); err != nil {
		return nil, err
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
