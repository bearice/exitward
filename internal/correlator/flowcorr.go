package correlator

import (
	"context"
	"time"

	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/store"
)

// Phase 3D server-side 5-tuple / time correlation.
//
// Independent flow sources (Suricata EVE, conntrack, the TLS / HTTP proxies)
// report the same connection under different sensor_flow_id namespaces; a
// source is one (agent_id, sensor_instance_id, sensor_run_id).
// A flow_summary is matched with every stored row of the same network and
// (src_ip, src_port, dst_ip, dst_port, l4_proto) whose started_at lies
// within FlowCorrelationWindow of the flow's [start, end]:
//
//   - L7 inheritance: a peer carrying a validated SNI / HTTP Host lends it
//     to the flow (stored on the flow row too), so a conntrack flow is
//     attributed to its domain instead of raising a false raw_ip review.
//   - Coalescing: when a peer from another sensor was already credited as
//     a flow, this flow is stored (evidence, timeline) but never credited
//     again: no second baseline sighting, byte delta, beacon sample, TI
//     check or raw_ip review. The first credited source wins; the decision
//     is remembered per flow identity so its later updates stay coalesced.

// FlowCorrelationWindow bounds the start/end skew between flow sources.
const FlowCorrelationWindow = 30 * time.Second

// maxCoalescedFlows bounds the in-memory coalescing decisions (FIFO).
const maxCoalescedFlows = 16384

type flowIdentity struct {
	network, agent, sensor, run, flow string
}

type peerMatch struct {
	self      *store.FlowSummaryRecord
	l7Domain  string // normalized SNI / HTTP Host inherited from a peer
	l7SNI     string
	l7Host    string
	l7Proto   string
	coalesced bool
}

// correlatePeers finds same-5-tuple rows from other sensors for a flow.
func (e *Engine) correlatePeers(ctx context.Context, id flowIdentity, srcIP string, srcPort int, dstIP string, dstPort int, proto string, start, end time.Time) (peerMatch, error) {
	var m peerMatch
	if end.Before(start) {
		end = start
	}
	rows, err := e.store.LookupPeerFlows(ctx, store.PeerFlowQuery{NetworkID: id.network, SrcIP: srcIP, SrcPort: srcPort, DstIP: dstIP,
		DstPort: dstPort, L4Proto: proto, From: start.Add(-FlowCorrelationWindow), To: end.Add(FlowCorrelationWindow)})
	if err != nil {
		return m, err
	}
	best := time.Duration(-1)
	countedPeer := false
	for i := range rows {
		r := &rows[i]
		if r.AgentID == id.agent && r.SensorInstanceID == id.sensor && r.SensorRunID == id.run {
			if r.SensorFlowID == id.flow {
				m.self = r
			}
			// Same source (one sensor run): a different flow id is a
			// different connection, never a peer view of this one.
			continue
		}
		if store.FlowCounted(*r) {
			countedPeer = true
		}
		dom := ""
		if n, err := domain.Normalize(r.SNI); err == nil {
			dom = n
		} else if n, err := domain.Normalize(domain.StripOptionalPort(r.HTTPHost)); err == nil {
			dom = n
		}
		if dom == "" {
			continue
		}
		d := r.StartedAt.Sub(start)
		if d < 0 {
			d = -d
		}
		if best < 0 || d < best {
			best, m.l7Domain, m.l7SNI, m.l7Host, m.l7Proto = d, dom, r.SNI, r.HTTPHost, r.AppProto
		}
	}
	key := id
	if m.self != nil && store.FlowCounted(*m.self) {
		// Already credited (or coalesced) on an earlier update: keep the
		// decision made then.
		m.coalesced = e.isCoalesced(key)
		return m, nil
	}
	if countedPeer {
		m.coalesced = true
		e.markCoalesced(key)
	}
	return m, nil
}

func (e *Engine) isCoalesced(k flowIdentity) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.coalesced[k]
	return ok
}

func (e *Engine) markCoalesced(k flowIdentity) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.coalesced == nil {
		e.coalesced = map[flowIdentity]struct{}{}
	}
	if _, ok := e.coalesced[k]; ok {
		return
	}
	if len(e.coalescedOrder) >= maxCoalescedFlows {
		old := e.coalescedOrder[0]
		e.coalescedOrder = e.coalescedOrder[1:]
		delete(e.coalesced, old)
	}
	e.coalesced[k] = struct{}{}
	e.coalescedOrder = append(e.coalescedOrder, k)
}

// CoalescedFlows is the number of remembered coalescing decisions.
func (e *Engine) CoalescedFlows() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.coalesced)
}
