package integration_test

// Phase 3D gate (SQLite + PostgreSQL via EXITWARD_TEST_PG_DSN): server-side
// 5-tuple / time correlation of conntrack flow_summaries with Suricata EVE
// l7_observation / flow records. A conntrack flow inherits the SNI of the
// same connection (no false raw_ip), and enabling both flow sources never
// double-counts a connection in baselines, in either arrival order.

import (
	"context"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

type corrEnv struct {
	t     *testing.T
	st    store.Store
	cor   *correlator.Engine
	agent *authz.AgentPrincipal
	seq   int64
}

func newCorrEnv(t *testing.T, st store.Store, graceSec int) *corrEnv {
	t.Helper()
	cfg := phase2Config()
	cfg.Limits.DNSReconcileGraceSec = graceSec
	cor := correlator.New(st, cfg)
	if err := cor.SeedStaticInventory(context.Background()); err != nil {
		t.Fatal(err)
	}
	return &corrEnv{t: t, st: st, cor: cor, agent: &authz.AgentPrincipal{AgentID: "gw-p", NetworkID: "net-p", Name: "GW P", Role: "ingest_only"}}
}

func (c *corrEnv) send(evs ...protocol.TelemetryEvent) {
	c.t.Helper()
	c.seq++
	hash, err := protocol.ComputeEventsHash(evs)
	if err != nil {
		c.t.Fatal(err)
	}
	if _, err := c.cor.ProcessBatch(context.Background(), c.agent, &protocol.IngestBatch{SchemaVersion: protocol.SchemaVersionV1,
		BootEpoch: "ep-3d", BatchSeq: c.seq, PayloadSHA256: hash, SentAt: time.Now().UTC(), Events: evs}); err != nil {
		c.t.Fatal(err)
	}
}

const (
	eveSensor, eveRun = "gw-sensor", "suricata-run-1"
	ctSensor, ctRun   = "gw-sensor", "conntrack-run-1"
	corrSrc           = "192.0.2.21"
)

func eveTLS(id string, sport int, dst string, sni string, at time.Time) protocol.TelemetryEvent {
	has := true
	return protocol.TelemetryEvent{Kind: protocol.EventKindL7Observation, EventID: id + ":tls", SensorInstanceID: eveSensor, SensorRunID: eveRun,
		SensorFlowID: id, CapturePoint: "lan-pre-nat", ObservedAt: at,
		L7: &protocol.L7Observation{SrcIP: corrSrc, SrcPort: sport, DstIP: dst, DstPort: 443, L4Proto: "tcp", AppProto: "tls", SNI: "app.example.com", HasSNI: &has}}
}

func flowEv(sensor, run, id string, sport int, dst string, dport int, out, in int64, start time.Time, appProto string) protocol.TelemetryEvent {
	return protocol.TelemetryEvent{Kind: protocol.EventKindFlowSummary, EventID: run + ":" + id, SensorInstanceID: sensor, SensorRunID: run,
		SensorFlowID: id, CapturePoint: "lan-pre-nat", ObservedAt: start.Add(10 * time.Second),
		Flow: &protocol.FlowSummary{SrcIP: corrSrc, SrcPort: sport, DstIP: dst, DstPort: dport, L4Proto: "tcp", AppProto: appProto,
			BytesOut: out, BytesIn: in, DurationSec: 10, StartedAt: start, EndedAt: start.Add(10 * time.Second), State: "closed"}}
}

func (c *corrEnv) baseline(targetType, target string, port int) *store.BaselineRecord {
	c.t.Helper()
	items, err := c.st.ListBaselines(context.Background(), store.BaselineQuery{NetworkIDs: []string{"net-p"}, HostID: "ws-1", TargetType: targetType, ExactTarget: target, Limit: 50})
	if err != nil {
		c.t.Fatal(err)
	}
	for i := range items {
		if items[i].DstPort == port && items[i].L4Proto == "tcp" {
			return &items[i]
		}
	}
	return nil
}

func (c *corrEnv) rawReviews(dst string) int {
	c.t.Helper()
	items, err := c.st.ListReviewItems(context.Background(), store.ReviewQuery{NetworkIDs: []string{"net-p"}, Target: dst, TargetType: "raw_ip", Limit: 50})
	if err != nil {
		c.t.Fatal(err)
	}
	return len(items)
}

func (c *corrEnv) flowDomain(run, id string) string {
	c.t.Helper()
	d, err := c.st.LookupFlowDomain(context.Background(), "net-p", "gw-p", eveSensor, run, id)
	if err != nil {
		c.t.Fatal(err)
	}
	return d
}

func TestPhase3DConntrackSuricataCorrelation(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runConntrackSuricataCorrelation(t, st) })
	}
}

func runConntrackSuricataCorrelation(t *testing.T, st store.Store) {
	c := newCorrEnv(t, st, 0)
	t0 := time.Now().UTC().Add(-5 * time.Minute).Truncate(time.Second)

	// A. Suricata TLS + EVE flow first, conntrack DESTROY of the same
	// connection later: the conntrack flow is coalesced.
	c.send(eveTLS("eve-1", 50001, "203.0.113.10", "app.example.com", t0.Add(time.Second)),
		flowEv(eveSensor, eveRun, "eve-1", 50001, "203.0.113.10", 443, 1000, 2000, t0, "tls"))
	b := c.baseline("domain", "app.example.com", 443)
	if b == nil || b.BytesOutTotal != 1000 || b.BytesInTotal != 2000 {
		t.Fatalf("after suricata: %+v", b)
	}
	hits := b.HitCount
	c.send(flowEv(ctSensor, ctRun, "ct-1-1", 50001, "203.0.113.10", 443, 1100, 2100, t0.Add(200*time.Millisecond), ""))
	b = c.baseline("domain", "app.example.com", 443)
	if b.HitCount != hits || b.BytesOutTotal != 1000 || b.BytesInTotal != 2000 {
		t.Fatalf("conntrack duplicate double-counted: %+v (hits before %d)", b, hits)
	}
	if c.baseline("raw_ip", "203.0.113.10", 443) != nil || c.rawReviews("203.0.113.10") != 0 {
		t.Fatal("correlated conntrack flow must not become raw_ip")
	}
	if d := c.flowDomain(ctRun, "ct-1-1"); d != "app.example.com" {
		t.Fatalf("conntrack flow did not inherit SNI: %q", d)
	}
	if c.cor.CoalescedFlows() != 1 {
		t.Fatalf("coalesced %d", c.cor.CoalescedFlows())
	}

	// B. Suricata TLS record, then conntrack DESTROY (credited with the
	// inherited SNI), then the Suricata EVE flow record (coalesced).
	t1 := t0.Add(time.Minute)
	c.send(eveTLS("eve-2", 50002, "203.0.113.11", "app.example.com", t1.Add(time.Second)))
	b = c.baseline("domain", "app.example.com", 443)
	hits, out := b.HitCount, b.BytesOutTotal
	c.send(flowEv(ctSensor, ctRun, "ct-2-1", 50002, "203.0.113.11", 443, 700, 900, t1, ""))
	b = c.baseline("domain", "app.example.com", 443)
	if b.HitCount != hits+1 || b.BytesOutTotal != out+700 {
		t.Fatalf("conntrack flow not credited to the inherited domain: %+v", b)
	}
	if c.rawReviews("203.0.113.11") != 0 || c.baseline("raw_ip", "203.0.113.11", 443) != nil {
		t.Fatal("conntrack flow with a Suricata SNI peer raised raw_ip")
	}
	hits, out = b.HitCount, b.BytesOutTotal
	c.send(flowEv(eveSensor, eveRun, "eve-2", 50002, "203.0.113.11", 443, 650, 880, t1.Add(100*time.Millisecond), "tls"))
	b = c.baseline("domain", "app.example.com", 443)
	if b.HitCount != hits || b.BytesOutTotal != out {
		t.Fatalf("suricata flow after conntrack double-counted: %+v", b)
	}
	// A later update of the coalesced EVE flow stays coalesced.
	c.send(flowEv(eveSensor, eveRun, "eve-2", 50002, "203.0.113.11", 443, 950, 1200, t1.Add(100*time.Millisecond), "tls"))
	if b = c.baseline("domain", "app.example.com", 443); b.BytesOutTotal != out {
		t.Fatalf("coalesced flow update counted: %+v", b)
	}

	// C. Outside the window, or a different 5-tuple, nothing is merged: a
	// bare conntrack flow with no L7 / DNS evidence is still raw_ip.
	c.send(flowEv(ctSensor, ctRun, "ct-3-1", 50001, "203.0.113.10", 443, 10, 10, t0.Add(10*time.Minute), ""))
	c.send(flowEv(ctSensor, ctRun, "ct-4-1", 50004, "203.0.113.30", 8443, 500, 500, t0, ""))
	if c.rawReviews("203.0.113.30") != 1 {
		t.Fatal("uncorrelated conntrack flow must stay raw_ip")
	}
	if c.flowDomain(ctRun, "ct-3-1") != "" {
		t.Fatal("flow outside the window inherited a domain")
	}
	if rb := c.baseline("raw_ip", "203.0.113.10", 443); rb == nil {
		t.Fatal("out-of-window flow must be credited on its own")
	}
}

// TestPhase3DLateL7ReconcilesBufferedConntrackFlow: a conntrack flow that
// arrives before any L7 evidence waits for the DNS grace period; a Suricata
// TLS record of the same 5-tuple arriving meanwhile attributes it.
func TestPhase3DLateL7ReconcilesBufferedConntrackFlow(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) {
			c := newCorrEnv(t, st, 30)
			now := time.Now().UTC().Truncate(time.Second)
			c.send(flowEv(ctSensor, ctRun, "ct-9-1", 50009, "203.0.113.40", 443, 4000, 6000, now, ""))
			if c.rawReviews("203.0.113.40") != 0 {
				t.Fatal("flow must be buffered during the grace period")
			}
			c.send(eveTLS("eve-9", 50009, "203.0.113.40", "app.example.com", now.Add(time.Second)))
			if err := c.cor.ReconcilePending(context.Background(), now.Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			if c.rawReviews("203.0.113.40") != 0 || c.baseline("raw_ip", "203.0.113.40", 443) != nil {
				t.Fatal("late L7 peer must prevent a false raw_ip")
			}
			b := c.baseline("domain", "app.example.com", 443)
			if b == nil || b.BytesOutTotal != 4000 || b.BytesInTotal != 6000 {
				t.Fatalf("buffered flow not credited to the L7 domain: %+v", b)
			}
			if d := c.flowDomain(ctRun, "ct-9-1"); d != "app.example.com" {
				t.Fatalf("flow matched_domain %q", d)
			}
		})
	}
}
