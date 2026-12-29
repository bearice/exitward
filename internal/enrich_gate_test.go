package integration_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
	"github.com/bearice/exitward/internal/triage"
)

// recordingEnqueuer captures enrichment requests and the batch-commit state
// observed at enqueue time.
type recordingEnqueuer struct {
	mu    sync.Mutex
	jobs  []string
	check func(targetType, target string)
}

func (r *recordingEnqueuer) Enqueue(targetType, target string, force bool) bool {
	if r.check != nil {
		r.check(targetType, target)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.jobs = append(r.jobs, targetType+"|"+target)
	return true
}

func (r *recordingEnqueuer) has(job string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, j := range r.jobs {
		if j == job {
			return true
		}
	}
	return false
}

func (r *recordingEnqueuer) count(job string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, j := range r.jobs {
		if j == job {
			n++
		}
	}
	return n
}

func enrichGateConfig() *config.ServerConfig {
	return &config.ServerConfig{
		Limits:   config.LimitsConfig{MaxEventsPerBatch: 500, MaxDNSAnswersPerEvent: 64, MaxNewBaselinesPerHostHour: 100, MaxActiveReviewsPerHost: 100, DNSReconcileGraceSec: 0},
		Networks: []config.NetworkConfig{{ID: "net-e", Name: "Enrich", LocalCIDRs: []string{"192.0.2.0/24", "2001:db8:1::/64"}}},
		StaticHosts: []config.StaticHostConfig{
			{ID: "obs-a", NetworkID: "net-e", Role: "workstation", Mode: "observe", AgentAutonomy: "suggest_only", IPs: []string{"192.0.2.41"}},
			{ID: "obs-b", NetworkID: "net-e", Role: "workstation", Mode: "observe", AgentAutonomy: "suggest_only", IPs: []string{"192.0.2.42"}},
			{ID: "warn-c", NetworkID: "net-e", Role: "workstation", Mode: "warn", AgentAutonomy: "suggest_only", IPs: []string{"192.0.2.43"}},
		},
		Agents:     []config.AgentCredConfig{{ID: "gw-e", NetworkID: "net-e", Name: "GW E", Role: "ingest_only", Token: "agent-e"}},
		Enrichment: config.EnrichmentConfig{Enabled: true, NRDDays: 30},
	}
}

func TestEnrichmentGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runEnrichmentGate(t, st) })
	}
}

func runEnrichmentGate(t *testing.T, st store.Store) {
	ctx := context.Background()
	cfg := enrichGateConfig()
	cor := correlator.New(st, cfg)
	if err := cor.SeedStaticInventory(ctx); err != nil {
		t.Fatal(err)
	}
	// Enqueues must happen only after the ingest batch committed: the new
	// baseline is already visible to an independent reader at enqueue time.
	var uncommitted []string
	var umu sync.Mutex
	rq := &recordingEnqueuer{check: func(targetType, target string) {
		if targetType != "domain" {
			return
		}
		bs, err := st.ListBaselines(context.Background(), store.BaselineQuery{NetworkIDs: []string{"net-e"}, TargetType: "domain", Search: target, Limit: 50})
		if err == nil && len(bs) > 0 {
			return
		}
		umu.Lock()
		uncommitted = append(uncommitted, target)
		umu.Unlock()
	}}
	cor.SetEnricher(rq)

	agent := &authz.AgentPrincipal{AgentID: "gw-e", NetworkID: "net-e", Name: "GW E", Role: "ingest_only"}
	seq := int64(0)
	ingest := func(evs ...protocol.TelemetryEvent) {
		t.Helper()
		seq++
		hash, _ := protocol.ComputeEventsHash(evs)
		if _, err := cor.ProcessBatch(ctx, agent, &protocol.IngestBatch{SchemaVersion: protocol.SchemaVersionV1, BootEpoch: "ep-e", BatchSeq: seq,
			PayloadSHA256: hash, SentAt: time.Now().UTC(), Events: evs}); err != nil {
			t.Fatalf("ProcessBatch: %v", err)
		}
		if err := cor.ReconcilePending(ctx, time.Now().UTC().Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	evN := 0
	tls := func(src, dst, sni string) protocol.TelemetryEvent {
		evN++
		return protocol.TelemetryEvent{Kind: protocol.EventKindL7Observation, EventID: fmt.Sprintf("e-l7-%d", evN), SensorInstanceID: "s", SensorRunID: "r",
			SensorFlowID: fmt.Sprintf("e-f-%d", evN), ObservedAt: now,
			L7: &protocol.L7Observation{SrcIP: src, DstIP: dst, DstPort: 443, L4Proto: "tcp", AppProto: "tls", SNI: sni}}
	}
	dnsOnly := func(client, qname string) protocol.TelemetryEvent {
		evN++
		return protocol.TelemetryEvent{Kind: protocol.EventKindDNSObservation, EventID: fmt.Sprintf("e-dns-%d", evN), SensorInstanceID: "s", SensorRunID: "r", ObservedAt: now,
			DNS: &protocol.DNSObservation{ClientIP: client, ResolverIP: "198.51.100.53", QName: qname, RRType: "A", RCode: "NOERROR",
				Answers: []protocol.DNSRR{{Owner: qname, RRType: "A", RData: "203.0.113.99", TTLSec: 300}}}}
	}
	flow := func(src, dst string, port int) protocol.TelemetryEvent {
		evN++
		return protocol.TelemetryEvent{Kind: protocol.EventKindFlowSummary, EventID: fmt.Sprintf("e-fl-%d", evN), SensorInstanceID: "s", SensorRunID: "r",
			SensorFlowID: fmt.Sprintf("e-ff-%d", evN), ObservedAt: now,
			Flow: &protocol.FlowSummary{SrcIP: src, SrcPort: 50000 + evN, DstIP: dst, DstPort: port, L4Proto: "tcp", BytesOut: 4000, BytesIn: 9000, DurationSec: 5, StartedAt: now, EndedAt: now, State: "closed"}}
	}
	review := func(host, target string) *store.ReviewItemRecord {
		t.Helper()
		items, err := st.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{"net-e"}, HostID: host, Target: target, Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		for i := range items {
			if store.IsActiveReviewStatus(items[i].Status) {
				return &items[i]
			}
		}
		return nil
	}
	assertNoPolicy := func() {
		t.Helper()
		if _, err := st.GetLatestRevision(ctx, "net-e"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("enrichment emitted a policy revision (err=%v)", err)
		}
		if rules, _ := st.ListPolicyRules(ctx, []string{"net-e"}, "", ""); len(rules) != 0 {
			t.Fatalf("enrichment created policy rules: %+v", rules)
		}
	}
	age := func(d int) *int { return &d }
	fresh := func(target string, days int) *store.EnrichmentRecord {
		reg := time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour)
		return &store.EnrichmentRecord{TargetType: "domain", Target: target, Status: "fresh", RDAPServer: "https://rdap.example.net/",
			RegisteredAt: &reg, DomainAgeDays: age(days), Registrar: "Example Registrar", TIMatchesJSON: "[]",
			FetchedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour)}
	}

	// ---- 1. Observe-mode NRD: new domains are queued post-commit without a first_seen review.
	ingest(
		tls("192.0.2.41", "203.0.113.10", "fresh.nrd-example.org"),
		tls("192.0.2.42", "203.0.113.10", "fresh.nrd-example.org"),
		tls("192.0.2.41", "203.0.113.11", "old.example.com"),
		dnsOnly("192.0.2.41", "dnsonly.example.net"),
	)
	if len(uncommitted) != 0 {
		t.Fatalf("enrichment queued before the batch committed: %v", uncommitted)
	}
	if !rq.has("domain|fresh.nrd-example.org") || !rq.has("domain|old.example.com") {
		t.Fatalf("observe-mode new domains not queued: %v", rq.jobs)
	}
	if rq.count("domain|fresh.nrd-example.org") != 1 {
		t.Fatalf("batch enqueues must be de-duplicated: %v", rq.jobs)
	}
	if rq.has("domain|dnsonly.example.net") {
		t.Fatal("DNS-only sightings must not be queued")
	}
	if review("obs-a", "fresh.nrd-example.org") != nil {
		t.Fatal("observe mode raised first_seen")
	}
	// Repeat sightings are not new baselines and are not re-queued.
	ingest(tls("192.0.2.41", "203.0.113.10", "fresh.nrd-example.org"))
	if rq.count("domain|fresh.nrd-example.org") != 1 {
		t.Fatalf("existing baseline re-queued: %v", rq.jobs)
	}

	// An old domain never raises NRD.
	if err := cor.ApplyEnrichment(ctx, "old.example.com", fresh("example.com", 4000)); err != nil {
		t.Fatal(err)
	}
	if review("obs-a", "old.example.com") != nil {
		t.Fatal("old domain raised a review")
	}
	// A young domain raises NRD for every host that baselined it.
	if err := cor.ApplyEnrichment(ctx, "fresh.nrd-example.org", fresh("nrd-example.org", 3)); err != nil {
		t.Fatal(err)
	}
	ra, rb := review("obs-a", "fresh.nrd-example.org"), review("obs-b", "fresh.nrd-example.org")
	if ra == nil || rb == nil {
		t.Fatal("observe-mode NRD review missing")
	}
	for _, r := range []*store.ReviewItemRecord{ra, rb} {
		if !contains(r.TriggerReasons, "newly_registered_domain") || contains(r.TriggerReasons, "first_seen") || r.RiskScore < 80 {
			t.Fatalf("NRD review %+v", r)
		}
		var ev map[string]any
		_ = json.Unmarshal([]byte(r.EvidenceJSON), &ev)
		enr, _ := ev["enrichment"].(map[string]any)
		if ev["host_id"] != r.HostID || enr["domain_age_days"] != float64(3) || enr["registrable_domain"] != "nrd-example.org" {
			t.Fatalf("NRD evidence not host-scoped/enriched: %s", r.EvidenceJSON)
		}
	}
	if ra.EvidenceDigest == rb.EvidenceDigest {
		t.Fatal("evidence digests must be host-scoped")
	}
	// Idempotent: re-applying the same result changes nothing.
	if err := cor.ApplyEnrichment(ctx, "fresh.nrd-example.org", fresh("nrd-example.org", 3)); err != nil {
		t.Fatal(err)
	}
	if again := review("obs-a", "fresh.nrd-example.org"); again.Version != ra.Version || again.EvidenceDigest != ra.EvidenceDigest {
		t.Fatalf("re-apply churned the review: %+v -> %+v", ra, again)
	}
	if rq.count("domain|fresh.nrd-example.org") != 1 {
		t.Fatal("ApplyEnrichment re-queued its own target")
	}

	// Warn-mode first_seen review is escalated in place and keeps first_seen.
	ingest(tls("192.0.2.43", "203.0.113.12", "warn.nrd-example.org"))
	if rq.count("domain|warn.nrd-example.org") != 1 {
		t.Fatalf("warn-mode first_seen + new baseline must queue once: %v", rq.jobs)
	}
	before := review("warn-c", "warn.nrd-example.org")
	if before == nil || !contains(before.TriggerReasons, "first_seen") {
		t.Fatal("warn-mode first_seen missing")
	}
	if err := cor.ApplyEnrichment(ctx, "warn.nrd-example.org", fresh("nrd-example.org", 3)); err != nil {
		t.Fatal(err)
	}
	after := review("warn-c", "warn.nrd-example.org")
	if after.ID != before.ID || !contains(after.TriggerReasons, "first_seen") || !contains(after.TriggerReasons, "newly_registered_domain") {
		t.Fatalf("warn review not escalated in place: %+v", after)
	}
	assertNoPolicy()

	// ---- 2. Raw-IP reviews are queued for IP enrichment; ASN/org attach without new reasons.
	ingest(flow("192.0.2.41", "203.0.113.20", 8443), flow("192.0.2.41", "203.0.113.21", 8443))
	if !rq.has("raw_ip|203.0.113.20") || !rq.has("raw_ip|203.0.113.21") {
		t.Fatalf("raw_ip review targets not queued: %v", rq.jobs)
	}
	rawBefore := review("obs-a", "203.0.113.20")
	if rawBefore == nil || !contains(rawBefore.TriggerReasons, "raw_ip") {
		t.Fatal("raw_ip review missing")
	}
	ipRec := &store.EnrichmentRecord{TargetType: "raw_ip", Target: "203.0.113.20", Status: "fresh", ASN: "AS64500", Org: "Example Hosting",
		RDAPServer: "https://rdap.example.net/", TIMatchesJSON: "[]", FetchedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := cor.ApplyEnrichment(ctx, "203.0.113.20", ipRec); err != nil {
		t.Fatal(err)
	}
	rawAfter := review("obs-a", "203.0.113.20")
	var ev map[string]any
	_ = json.Unmarshal([]byte(rawAfter.EvidenceJSON), &ev)
	enr, _ := ev["enrichment"].(map[string]any)
	if enr["asn"] != "AS64500" || enr["org"] != "Example Hosting" || ev["dst_ip"] != "203.0.113.20" {
		t.Fatalf("ASN/org not attached: %s", rawAfter.EvidenceJSON)
	}
	if rawAfter.EvidenceDigest == rawBefore.EvidenceDigest || rawAfter.OccurrenceCount != rawBefore.OccurrenceCount ||
		rawAfter.RiskScore != rawBefore.RiskScore || len(rawAfter.TriggerReasons) != len(rawBefore.TriggerReasons) {
		t.Fatalf("attach must only change evidence: %+v -> %+v", rawBefore, rawAfter)
	}
	if err := cor.ApplyEnrichment(ctx, "203.0.113.20", ipRec); err != nil {
		t.Fatal(err)
	}
	if again := review("obs-a", "203.0.113.20"); again.Version != rawAfter.Version {
		t.Fatal("unchanged enrichment re-attached")
	}

	// ---- 3. TI hits raise ti_hit on IP reviews and on observe-host domain baselines.
	tiIP := *ipRec
	tiIP.Target, tiIP.TIMatchesJSON = "203.0.113.21", `[{"indicator":"203.0.113.0/24","kind":"cidr","feed":"feed.txt"}]`
	if err := cor.ApplyEnrichment(ctx, "203.0.113.21", &tiIP); err != nil {
		t.Fatal(err)
	}
	if r := review("obs-a", "203.0.113.21"); r == nil || !contains(r.TriggerReasons, "ti_hit") || !contains(r.TriggerReasons, "raw_ip") || r.RiskScore < 90 {
		t.Fatalf("raw_ip ti_hit: %+v", r)
	}
	ingest(tls("192.0.2.42", "203.0.113.30", "c2.ti-example.net"))
	if review("obs-b", "c2.ti-example.net") != nil {
		t.Fatal("observe mode raised first_seen")
	}
	tiDom := &store.EnrichmentRecord{TargetType: "domain", Target: "ti-example.net", Status: "unavailable", LastError: "rdap HTTP 503",
		TIMatchesJSON: `[{"indicator":"ti-example.net","kind":"domain_suffix","feed":"feed.txt"}]`, FetchedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := cor.ApplyEnrichment(ctx, "c2.ti-example.net", tiDom); err != nil {
		t.Fatal(err)
	}
	r := review("obs-b", "c2.ti-example.net")
	if r == nil || !contains(r.TriggerReasons, "ti_hit") || contains(r.TriggerReasons, "newly_registered_domain") || r.RiskScore < 90 {
		t.Fatalf("domain ti_hit (RDAP unavailable): %+v", r)
	}
	assertNoPolicy()

	// ---- 4. The LLM worker receives cached enrichment for the review target.
	if err := st.UpsertEnrichment(ctx, store.EnrichmentRecord{TargetType: "raw_ip", Target: "203.0.113.21", Status: "fresh", ASN: "AS64500", Org: "Example Hosting",
		TIMatchesJSON: tiIP.TIMatchesJSON, FetchedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	reg := now.Add(-72 * time.Hour)
	if err := st.UpsertEnrichment(ctx, store.EnrichmentRecord{TargetType: "domain", Target: "nrd-example.org", Status: "fresh", RegisteredAt: &reg,
		DomainAgeDays: age(3), Registrar: "Example Registrar", TIMatchesJSON: "[]", FetchedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	cap := &capturingAssessor{inputs: map[string]triage.Input{}}
	if _, err := triage.NewWorker(st, cap, 100, 50).RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	ipIn, ok := cap.get("203.0.113.21")
	if !ok || ipIn.Enrichment == nil || ipIn.Enrichment.ASN != "AS64500" || ipIn.Enrichment.Org != "Example Hosting" ||
		len(ipIn.Enrichment.TIMatches) != 1 || ipIn.Enrichment.TIMatches[0] != "cidr:203.0.113.0/24" {
		t.Fatalf("raw_ip triage input enrichment: %+v", ipIn.Enrichment)
	}
	domIn, ok := cap.get("fresh.nrd-example.org")
	if !ok || domIn.Enrichment == nil || domIn.Enrichment.DomainAgeDays == nil || *domIn.Enrichment.DomainAgeDays != 3 || domIn.Enrichment.Registrar != "Example Registrar" {
		t.Fatalf("domain triage input enrichment (registrable fallback): %+v", domIn.Enrichment)
	}
	assertNoPolicy()
}

type capturingAssessor struct {
	mu     sync.Mutex
	inputs map[string]triage.Input
}

func (c *capturingAssessor) Enabled() bool { return true }
func (c *capturingAssessor) Assess(_ context.Context, in triage.Input) (*store.AssessmentRecord, error) {
	c.mu.Lock()
	c.inputs[in.Target] = in
	c.mu.Unlock()
	return &store.AssessmentRecord{ID: store.NewID(), ActorType: "llm_triage", ActorID: "fake", RecommendedAction: "escalate",
		RiskScore: 50, Confidence: 0.5, Reasoning: "fake", CreatedAt: time.Now().UTC()}, nil
}

func (c *capturingAssessor) get(target string) (triage.Input, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	in, ok := c.inputs[target]
	return in, ok
}
