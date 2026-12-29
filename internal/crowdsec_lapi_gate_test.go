package integration_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	crowdseclapi "github.com/bearice/exitward/internal/adapters/crowdsec_lapi"
	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

const tiNet = "net-ti"

// mockLAPI is a scripted CrowdSec LAPI decision stream.
type mockLAPI struct {
	mu       sync.Mutex
	startup  crowdseclapi.StreamResponse
	deltas   []crowdseclapi.StreamResponse
	failNext int
	requests []string // "startup=<bool>" per request
	badKeys  int
}

func (m *mockLAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.URL.Path != "/v1/decisions/stream" || r.Method != http.MethodGet {
		http.NotFound(w, r)
		return
	}
	if r.Header.Get("X-Api-Key") != "lapi-test-key" {
		m.badKeys++
		http.Error(w, `{"message":"access forbidden"}`, http.StatusForbidden)
		return
	}
	startup := r.URL.Query().Get("startup")
	m.requests = append(m.requests, "startup="+startup)
	if m.failNext > 0 {
		m.failNext--
		http.Error(w, "lapi overloaded", http.StatusInternalServerError)
		return
	}
	var resp crowdseclapi.StreamResponse
	if startup == "true" {
		resp = m.startup
	} else if len(m.deltas) > 0 {
		resp, m.deltas = m.deltas[0], m.deltas[1:]
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (m *mockLAPI) lastRequest() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.requests) == 0 {
		return ""
	}
	return m.requests[len(m.requests)-1]
}

func dec(id int64, origin, scope, value, dur, scenario string) crowdseclapi.Decision {
	return crowdseclapi.Decision{ID: id, Origin: origin, Type: "ban", Scope: scope, Value: value, Duration: dur, Scenario: scenario}
}

func tiConfig(lapiURL string) *config.ServerConfig {
	return &config.ServerConfig{
		Database: config.DatabaseConfig{Driver: "sqlite", DSN: "unused"},
		Limits: config.LimitsConfig{
			MaxEventsPerBatch: 500, MaxDNSAnswersPerEvent: 64,
			MaxNewBaselinesPerHostHour: 100, MaxActiveReviewsPerHost: 100, DNSReconcileGraceSec: 0,
		},
		Networks: []config.NetworkConfig{{ID: tiNet, Name: "TI LAN", LocalCIDRs: []string{"192.0.2.0/24", "2001:db8:1::/64"}}},
		StaticHosts: []config.StaticHostConfig{
			{ID: "ws-1", NetworkID: tiNet, DisplayName: "Workstation", Role: "workstation", Mode: "observe", AgentAutonomy: "suggest_only", IPs: []string{"192.0.2.21", "2001:db8:1::21"}},
			{ID: "srv-1", NetworkID: tiNet, DisplayName: "Protected Server", Role: "server", Mode: "observe", Protected: true, AgentAutonomy: "suggest_only", IPs: []string{"192.0.2.22"}},
		},
		Agents: []config.AgentCredConfig{{ID: "gw-ti", NetworkID: tiNet, Name: "GW TI", Role: "ingest_only", Token: "agent-ti-secret"}},
		APITokens: []config.APITokenConfig{
			{ID: "tok-ti", Principal: "admin", Token: "ti-admin-secret", NetworkIDs: []string{tiNet}, Capabilities: []string{"read"}},
		},
		Policy: config.PolicyConfig{}.WithDefaults(),
		Triage: config.TriageConfig{SuppressZeroReplyRawIP: true},
		CrowdSecLAPI: config.CrowdSecLAPIConfig{
			Enabled: true, NetworkID: tiNet, SourceInstance: "lapi-test", URL: lapiURL, APIKey: "lapi-test-key",
			PollIntervalSec: 60, TimeoutSec: 5,
		}.WithDefaults(),
	}
}

type tiEnv struct {
	st  store.Store
	cor *correlator.Engine
	gw  *authz.AgentPrincipal
	seq atomic.Int64
}

func (e *tiEnv) ingest(t *testing.T, events ...protocol.TelemetryEvent) {
	t.Helper()
	for i := range events {
		if events[i].EventID == "" {
			events[i].EventID = fmt.Sprintf("ti-ev-%d-%d", e.seq.Load(), i)
		}
		if events[i].SensorInstanceID == "" {
			events[i].SensorInstanceID = "s1"
		}
	}
	hash, err := protocol.ComputeEventsHash(events)
	if err != nil {
		t.Fatal(err)
	}
	seq := e.seq.Add(1)
	if _, err := e.cor.ProcessBatch(context.Background(), e.gw, &protocol.IngestBatch{
		SchemaVersion: protocol.SchemaVersionV1, BootEpoch: "boot-ti", BatchSeq: seq, PayloadSHA256: hash, SentAt: time.Now().UTC(), Events: events,
	}); err != nil {
		t.Fatalf("ProcessBatch seq %d: %v", seq, err)
	}
}

var tiFlowSeq atomic.Int64

func tiFlow(at time.Time, src, dst string, port int) protocol.TelemetryEvent {
	return protocol.TelemetryEvent{Kind: protocol.EventKindFlowSummary, ObservedAt: at, SensorRunID: "r1",
		SensorFlowID: fmt.Sprintf("ti-flow-%d", tiFlowSeq.Add(1)),
		Flow: &protocol.FlowSummary{SrcIP: src, SrcPort: 41000, DstIP: dst, DstPort: port, L4Proto: "tcp",
			BytesOut: 1200, BytesIn: 9000, DurationSec: 4, StartedAt: at, EndedAt: at.Add(4 * time.Second), State: "closed"}}
}

func tiL7(at time.Time, src, dst, sni string) protocol.TelemetryEvent {
	return protocol.TelemetryEvent{Kind: protocol.EventKindL7Observation, ObservedAt: at, SensorRunID: "r1",
		SensorFlowID: fmt.Sprintf("ti-flow-%d", tiFlowSeq.Add(1)),
		L7:           &protocol.L7Observation{SrcIP: src, SrcPort: 41001, DstIP: dst, DstPort: 443, L4Proto: "tcp", AppProto: "tls", SNI: sni}}
}

// tiReviews returns active reviews carrying the ti_hit reason keyed by target.
func tiReviews(t *testing.T, st store.Store) map[string]store.ReviewItemRecord {
	t.Helper()
	items, err := st.ListReviewItems(context.Background(), store.ReviewQuery{NetworkIDs: []string{tiNet}, Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]store.ReviewItemRecord{}
	for _, it := range items {
		for _, r := range it.TriggerReasons {
			if r == "ti_hit" {
				out[it.HostID+"|"+it.Target] = it
			}
		}
	}
	return out
}

func matchIDs(t *testing.T, st store.Store, ip, dom string, at time.Time) []string {
	t.Helper()
	recs, err := st.MatchExternalDecisions(context.Background(), tiNet, ip, dom, at)
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, len(recs))
	for _, r := range recs {
		ids = append(ids, r.DecisionID)
	}
	return ids
}

func TestCrowdSecLAPIDecisionSyncGate(t *testing.T) {
	eachStore(t, runCrowdSecLAPIGate)
}

func runCrowdSecLAPIGate(t *testing.T, st store.Store) {
	ctx := context.Background()
	lapi := &mockLAPI{}
	srv := httptest.NewServer(lapi)
	defer srv.Close()

	lapi.startup = crowdseclapi.StreamResponse{
		New: []crowdseclapi.Decision{
			dec(1, "crowdsec", "Ip", "203.0.113.10", "4h", "crowdsecurity/ssh-bf"),
			dec(2, "CAPI", "Range", "198.51.100.0/24", "24h", "crowdsecurity/http-probing"),
			dec(3, "exitward", "Ip", "203.0.113.66", "4h", "exitward/raw_ip"),                // loop: origin
			dec(4, "cscli", "Ip", "203.0.113.67", "4h", "exitward/beacon_suspected"),         // loop: scenario
			dec(5, "lists", "Domain", "Evil.Example.COM.", "12h", "lists:example-blocklist"), // domain scope
			dec(6, "crowdsec", "Ip", "2001:db8:ffff::5", "1h", "crowdsecurity/http-cve"),
			dec(7, "crowdsec", "Country", "ZZ", "4h", "crowdsecurity/geo"), // unsupported scope
			dec(10, "crowdsec", "Ip", "203.0.113.99", "-5m", "crowdsecurity/expired"),
		},
		Deleted: []crowdseclapi.Decision{dec(99, "crowdsec", "Ip", "203.0.113.250", "-1h", "x")},
	}

	cfg := tiConfig(srv.URL)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("ti config invalid: %v", err)
	}
	poller, err := crowdseclapi.New(cfg.CrowdSecLAPI, st)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Startup full sync.
	if err := poller.PollOnce(ctx); err != nil {
		t.Fatalf("startup poll: %v", err)
	}
	if got := lapi.lastRequest(); got != "startup=true" {
		t.Fatalf("first poll must be startup=true, got %q", got)
	}
	ps := poller.Stats()
	if ps.FullSyncs != 1 || ps.Upserted != 4 || ps.SkippedLoop != 2 || ps.SkippedInvalid != 2 {
		t.Fatalf("unexpected poller stats after startup: %+v", ps)
	}
	now := time.Now().UTC()
	for _, tc := range []struct {
		ip, dom string
		want    []string
	}{
		{"203.0.113.10", "", []string{"1"}},
		{"198.51.100.77", "", []string{"2"}},       // CIDR range
		{"::ffff:198.51.100.1", "", []string{"2"}}, // v4-mapped canonicalizes
		{"203.0.113.66", "", nil},                  // loop-prevented (origin exitward)
		{"203.0.113.67", "", nil},                  // loop-prevented (scenario exitward/)
		{"203.0.113.99", "", nil},                  // negative duration skipped
		{"203.0.113.11", "", nil},                  // unknown
		{"", "evil.example.com", []string{"5"}},    // normalized domain
		{"", "sub.evil.example.com", nil},          // exact domain only
		{"2001:db8:ffff::5", "", []string{"6"}},    // IPv6 exact
		{"2001:db8:ffff::6", "", nil},              // IPv6 neighbor
		{"203.0.113.10", "evil.example.com", []string{"1", "5"}},
	} {
		got := matchIDs(t, st, tc.ip, tc.dom, now)
		if fmt.Sprint(sortedCopy(got)) != fmt.Sprint(sortedCopy(tc.want)) {
			t.Errorf("match(%q, %q) = %v, want %v", tc.ip, tc.dom, got, tc.want)
		}
	}
	if recs, err := st.MatchExternalDecisions(ctx, "net-other", "203.0.113.10", "", now); err != nil || len(recs) != 0 {
		t.Fatalf("decisions must be network-scoped: %v %v", recs, err)
	}

	// 2. ti_hit reviews from L7 / flow observations, never policy.
	e := &tiEnv{st: st, cor: correlator.New(st, cfg), gw: &authz.AgentPrincipal{AgentID: "gw-ti", NetworkID: tiNet, Name: "GW TI", Role: "ingest_only"}}
	if err := e.cor.SeedStaticInventory(ctx); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-time.Minute)
	e.ingest(t,
		tiFlow(at, "192.0.2.21", "203.0.113.10", 443),                 // exact IP
		tiFlow(at, "192.0.2.22", "198.51.100.77", 8443),               // range, protected server
		tiL7(at, "192.0.2.21", "203.0.113.200", "evil.example.com"),   // domain via SNI
		tiFlow(at, "2001:db8:1::21", "2001:db8:ffff::5", 443),         // IPv6
		tiFlow(at, "192.0.2.21", "203.0.113.66", 443),                 // loop-prevented decision
		tiL7(at, "192.0.2.21", "203.0.113.201", "benign.example.net"), // clean
	)
	reviews := tiReviews(t, st)
	want := map[string]string{
		"ws-1|203.0.113.10":     "high",
		"srv-1|198.51.100.77":   "critical",
		"ws-1|evil.example.com": "high",
		"ws-1|2001:db8:ffff::5": "high",
	}
	for key, sev := range want {
		it, ok := reviews[key]
		if !ok {
			t.Errorf("missing ti_hit review %s (have %v)", key, mapKeys(reviews))
			continue
		}
		wantRisk := 85
		if sev == "critical" {
			wantRisk = 95
		}
		if it.RiskScore < wantRisk {
			t.Errorf("review %s risk %d, want >= %d", key, it.RiskScore, wantRisk)
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(it.EvidenceJSON), &ev); err != nil || ev["decisions"] == nil {
			t.Errorf("review %s evidence lacks decisions: %s", key, it.EvidenceJSON)
		}
	}
	if len(reviews) != len(want) {
		t.Errorf("unexpected ti_hit reviews: %v", mapKeys(reviews))
	}
	if rules, err := st.ListPolicyRules(ctx, []string{tiNet}, "", ""); err != nil || len(rules) != 0 {
		t.Fatalf("ti_hit must not create policy rules: %v %v", rules, err)
	}
	if rev, err := st.GetLatestRevision(ctx, tiNet); err == nil && rev != nil {
		t.Fatalf("ti_hit must not publish policy revisions, got revision %d", rev.Revision)
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetLatestRevision: %v", err)
	}

	// 3. Incremental delta: new + deleted, startup=false.
	lapi.mu.Lock()
	lapi.deltas = append(lapi.deltas, crowdseclapi.StreamResponse{
		New: []crowdseclapi.Decision{
			dec(8, "crowdsec", "Ip", "203.0.113.11", "4h", "crowdsecurity/ssh-slow-bf"),
			dec(9, "exitward", "Ip", "203.0.113.12", "4h", "exitward/no_sni"),
		},
		Deleted: []crowdseclapi.Decision{dec(1, "crowdsec", "Ip", "203.0.113.10", "-1s", "crowdsecurity/ssh-bf")},
	})
	lapi.mu.Unlock()
	if err := poller.PollOnce(ctx); err != nil {
		t.Fatalf("delta poll: %v", err)
	}
	if got := lapi.lastRequest(); got != "startup=false" {
		t.Fatalf("delta poll must be startup=false, got %q", got)
	}
	if ids := matchIDs(t, st, "203.0.113.10", "", now); len(ids) != 0 {
		t.Fatalf("deleted decision still matches: %v", ids)
	}
	if ids := matchIDs(t, st, "203.0.113.11", "", now); len(ids) != 1 || ids[0] != "8" {
		t.Fatalf("new decision not applied: %v", ids)
	}
	if ids := matchIDs(t, st, "203.0.113.12", "", now); len(ids) != 0 {
		t.Fatalf("exitward-provenance delta must be ignored: %v", ids)
	}

	// 4. Any failed poll forces the next poll to be a startup=true full sync
	// (which drops decisions absent from the new snapshot via a stale
	// generation); existing rows are retained until it commits.
	lapi.mu.Lock()
	lapi.failNext = 3
	lapi.startup = crowdseclapi.StreamResponse{New: []crowdseclapi.Decision{
		dec(5, "lists", "Domain", "evil.example.com", "12h", "lists:example-blocklist"),
		dec(6, "crowdsec", "Ip", "2001:db8:ffff::5", "1h", "crowdsecurity/http-cve"),
		dec(11, "crowdsec", "Range", "203.0.113.128/25", "2h", "crowdsecurity/port-scan"),
	}}
	lapi.mu.Unlock()
	for i := 0; i < 3; i++ {
		if err := poller.PollOnce(ctx); err == nil {
			t.Fatalf("poll %d should fail", i)
		}
		if want := map[bool]string{true: "startup=false", false: "startup=true"}[i == 0]; lapi.lastRequest() != want {
			t.Fatalf("failing poll %d: got %q, want %q", i, lapi.lastRequest(), want)
		}
	}
	if st := poller.Stats(); st.ConsecutiveErrors != 3 || st.LastError == "" {
		t.Fatalf("error accounting: %+v", st)
	}
	if err := poller.PollOnce(ctx); err != nil {
		t.Fatalf("recovery poll: %v", err)
	}
	if got := lapi.lastRequest(); got != "startup=true" {
		t.Fatalf("recovery poll must fall back to startup=true, got %q", got)
	}
	for ip, want := range map[string]int{"198.51.100.77": 0, "203.0.113.11": 0, "203.0.113.200": 1, "2001:db8:ffff::5": 1} {
		if ids := matchIDs(t, st, ip, "", now); len(ids) != want {
			t.Errorf("after resync match(%s) = %v, want %d hits", ip, ids, want)
		}
	}
	if st := poller.Stats(); st.ConsecutiveErrors != 0 || st.FullSyncs != 2 {
		t.Fatalf("stats after recovery: %+v", st)
	}

	// 5. Expiry: expired decisions stop matching immediately and are pruned
	// 24h after expiry.
	if ids := matchIDs(t, st, "2001:db8:ffff::5", "", now.Add(2*time.Hour)); len(ids) != 0 {
		t.Fatalf("expired decision still matches: %v", ids)
	}
	stats, err := st.PruneRetention(ctx, config.RetentionConfig{}, time.Hour, now.Add(27*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if stats.ExternalDecisionsDeleted != 2 { // ids 6 (1h) and 11 (2h); id 5 (12h) is inside the 24h tail
		t.Fatalf("expected 2 pruned decisions, got %d", stats.ExternalDecisionsDeleted)
	}
	if ids := matchIDs(t, st, "", "evil.example.com", now); len(ids) != 1 {
		t.Fatalf("unexpired decision must survive pruning: %v", ids)
	}
	lapi.mu.Lock()
	badKeys := lapi.badKeys
	lapi.mu.Unlock()
	if badKeys != 0 {
		t.Fatalf("poller sent a wrong api key %d times", badKeys)
	}
}

// TestCrowdSecLAPIDisabledIsNoop checks the correlator never consults the
// decision table when the feed is disabled.
func TestCrowdSecLAPIDisabledIsNoop(t *testing.T) {
	eachStore(t, func(t *testing.T, st store.Store) {
		ctx := context.Background()
		cfg := tiConfig("http://127.0.0.1:9")
		cfg.CrowdSecLAPI.Enabled = false
		exp := time.Now().UTC().Add(time.Hour)
		if err := st.ApplyExternalDecisionDelta(ctx, "manual", tiNet, []store.ExternalDecisionRecord{
			{DecisionID: "1", Scope: "ip", Value: "203.0.113.10", ExpiresAt: exp},
		}, nil, true, 1, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		e := &tiEnv{st: st, cor: correlator.New(st, cfg), gw: &authz.AgentPrincipal{AgentID: "gw-ti", NetworkID: tiNet, Name: "GW TI", Role: "ingest_only"}}
		if err := e.cor.SeedStaticInventory(ctx); err != nil {
			t.Fatal(err)
		}
		e.ingest(t, tiFlow(time.Now().UTC().Add(-time.Minute), "192.0.2.21", "203.0.113.10", 443))
		if r := tiReviews(t, st); len(r) != 0 {
			t.Fatalf("disabled feed must not raise ti_hit: %v", mapKeys(r))
		}
	})
}

// TestExternalDecisionDeltaAtomicity covers dedupe, generation-scoped full
// sync and per-source isolation directly against the store.
func TestExternalDecisionDeltaAtomicity(t *testing.T) {
	eachStore(t, func(t *testing.T, st store.Store) {
		ctx := context.Background()
		now := time.Now().UTC()
		exp := now.Add(time.Hour)
		rec := func(id, scope, val string) store.ExternalDecisionRecord {
			return store.ExternalDecisionRecord{DecisionID: id, Scope: scope, Value: val, Origin: "crowdsec", ExpiresAt: exp}
		}
		// Duplicate IDs in one delta: last one wins.
		mustT(t, st.ApplyExternalDecisionDelta(ctx, "src-a", tiNet, []store.ExternalDecisionRecord{
			rec("1", "ip", "203.0.113.1"), rec("1", "ip", "203.0.113.2"), rec("2", "range", "198.51.100.0/25"),
		}, nil, true, 10, now))
		mustT(t, st.ApplyExternalDecisionDelta(ctx, "src-b", tiNet, []store.ExternalDecisionRecord{
			rec("1", "ip", "203.0.113.1"),
		}, nil, true, 5, now))
		if ids := matchIDs(t, st, "203.0.113.2", "", now); len(ids) != 1 {
			t.Fatalf("dedupe last-wins failed: %v", ids)
		}
		if ids := matchIDs(t, st, "203.0.113.1", "", now); len(ids) != 1 {
			t.Fatalf("source isolation: want only src-b hit, got %v", ids)
		}
		if ids := matchIDs(t, st, "198.51.100.127", "", now); len(ids) != 1 {
			t.Fatalf("range /25 should contain .127: %v", ids)
		}
		if ids := matchIDs(t, st, "198.51.100.128", "", now); len(ids) != 0 {
			t.Fatalf("range /25 must not contain .128: %v", ids)
		}
		// Full sync of src-a with a newer generation drops only src-a stale rows.
		mustT(t, st.ApplyExternalDecisionDelta(ctx, "src-a", tiNet, []store.ExternalDecisionRecord{
			rec("3", "domain", "bad.example.org"),
		}, nil, true, 11, now))
		if ids := matchIDs(t, st, "203.0.113.2", "", now); len(ids) != 0 {
			t.Fatalf("stale src-a decision survived full sync: %v", ids)
		}
		if ids := matchIDs(t, st, "203.0.113.1", "", now); len(ids) != 1 {
			t.Fatalf("src-b decision removed by src-a full sync: %v", ids)
		}
		// Incremental delete + upsert in one delta.
		mustT(t, st.ApplyExternalDecisionDelta(ctx, "src-a", tiNet, []store.ExternalDecisionRecord{
			rec("4", "ip", "2001:db8:ffff::9"),
		}, []string{"3", "does-not-exist"}, false, 11, now))
		if ids := matchIDs(t, st, "", "bad.example.org", now); len(ids) != 0 {
			t.Fatalf("deleted domain decision still matches: %v", ids)
		}
		if ids := matchIDs(t, st, "2001:db8:ffff::9", "", now); len(ids) != 1 {
			t.Fatalf("ipv6 upsert missing: %v", ids)
		}
		// Bad inputs match nothing and do not error.
		if ids := matchIDs(t, st, "not-an-ip", "not a domain", now); len(ids) != 0 {
			t.Fatalf("garbage target matched: %v", ids)
		}
	})
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	if out == nil {
		out = []string{}
	}
	return out
}

func mapKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return sortedCopy(out)
}
