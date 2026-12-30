package integration_test

// Issue #26 triage P1 gate (SQLite + PostgreSQL via EXITWARD_TEST_PG_DSN):
//
//   - Response-direction IDS alerts (src remote, dst local) are normalized to
//     client -> server: the review keys on the remote server port (443), not
//     the client's ephemeral port, and a ":443" signal suppression matches
//     (hit_count increments). Outbound alerts are unchanged.
//   - Reviews raised by flows, L7 observations and external signals carry
//     src_ip / src_port / sensor_flow_id evidence without changing the dedup
//     key.
//   - signature_prefix suppressions silence a rotating-SID family while
//     non-matching signatures still raise; short / empty prefixes are
//     rejected on REST and MCP.
//   - get_review_detail no longer attaches unrelated same-port signals; an
//     exact sensor_flow_id still correlates.
//   - Flow timeline target lookups (IP literal -> dst_ip only; domain ->
//     matched_domain / sni / http_host) go through the bounded read path.
//   - Migration 0011 -> 0012 (PostgreSQL) keeps every suppression, admits
//     signature_prefix, adds the sni / http_host flow indexes and fails
//     closed on a missing/duplicated CHECK.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/bearice/exitward/internal/api"
	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/mcp"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
	"github.com/bearice/exitward/internal/store/factory"
	"github.com/bearice/exitward/internal/suppression"
)

func TestTriageP1Gate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runTriageP1Gate(t, st) })
	}
}

func runTriageP1Gate(t *testing.T, st store.Store) {
	ctx := context.Background()
	cfg := phase2Config()
	cfg.APITokens = append(cfg.APITokens, config.APITokenConfig{ID: "tok-triage", Principal: "triager", Token: "triage-secret",
		NetworkIDs: []string{"net-p"}, Capabilities: []string{"read", "triage"}})
	auth, err := authz.NewFromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cor := correlator.New(st, cfg)
	if err := cor.SeedStaticInventory(ctx); err != nil {
		t.Fatal(err)
	}
	signer, err := policy.GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	svc := policy.NewService(st, signer, cfg.Policy)
	mcpSrv := mcp.NewServer(st, auth, cfg.TrustedOrigins).WithPolicy(svc)
	apiSrv := api.NewServer(cfg, st, auth, cor, mcpSrv).WithPolicy(svc)
	srv := httptest.NewServer(apiSrv.Handler())
	defer srv.Close()
	hc := supHTTP{t: t, url: srv.URL}
	mcpURL := srv.URL + "/mcp"

	agent := &authz.AgentPrincipal{AgentID: "gw-p", NetworkID: "net-p", Name: "GW P", Role: "ingest_only"}
	now := time.Now().UTC().Truncate(time.Second)
	seq := int64(0)
	send := func(events ...protocol.TelemetryEvent) {
		t.Helper()
		seq++
		hash, err := protocol.ComputeEventsHash(events)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cor.ProcessBatch(ctx, agent, &protocol.IngestBatch{SchemaVersion: protocol.SchemaVersionV1, BootEpoch: "ep-p1",
			BatchSeq: seq, PayloadSHA256: hash, SentAt: now, Events: events}); err != nil {
			t.Fatalf("ProcessBatch seq=%d: %v", seq, err)
		}
	}
	// sig builds a Suricata alert exactly as the eve adapter reports it: the
	// indicator is the remote side, src/dst are the matched packet's.
	sig := func(id, flowID, srcIP string, srcPort int, dstIP string, dstPort int, sid int, signature string) protocol.TelemetryEvent {
		indicator := dstIP
		if strings.HasPrefix(dstIP, "192.0.2.") {
			indicator = srcIP
		}
		return protocol.TelemetryEvent{Kind: protocol.EventKindExternalSignal, EventID: id, SensorInstanceID: "suricata-p", SensorRunID: "run-1",
			SensorFlowID: flowID, ObservedAt: now, Signal: &protocol.ExternalSignal{Source: "suricata", SignalType: "ids_alert",
				SrcIP: srcIP, SrcPort: srcPort, DstIP: dstIP, DstPort: dstPort, L4Proto: "tcp", Indicator: indicator, Severity: "high",
				SignatureOrScenario: "SID:" + strconv.Itoa(sid) + " " + signature, Category: "Misc"}}
	}
	reviews := func(target string) []store.ReviewItemRecord {
		t.Helper()
		items, err := st.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{"net-p"}, HostID: "ws-1", Target: target, Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		return items
	}
	evidence := func(r store.ReviewItemRecord) map[string]any {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal([]byte(r.EvidenceJSON), &m); err != nil {
			t.Fatalf("evidence json: %v %s", err, r.EvidenceJSON)
		}
		return m
	}
	supBody := func(kind, value, targetValue string, port int) map[string]any {
		return map[string]any{"network_id": "net-p", "source": "suricata", "match_kind": kind, "match_value": value,
			"scope_type": "host", "scope_id": "ws-1", "target_type": "ip", "target_value": targetValue, "dst_port": port,
			"l4_proto": "tcp", "reason": "known benign"}
	}
	createSup := func(body map[string]any) string {
		t.Helper()
		code, _, res := hc.do("POST", "triage-secret", "/api/v1/suppressions", "", body)
		if code != http.StatusCreated {
			t.Fatalf("create suppression %v: %d %v", body, code, res)
		}
		s, _ := res["suppression"].(map[string]any)
		id, _ := s["id"].(string)
		if id == "" {
			t.Fatalf("no suppression id: %v", res)
		}
		return id
	}
	hits := func(id string) int64 {
		t.Helper()
		rec, err := st.GetSignalSuppression(ctx, "net-p", id)
		if err != nil {
			t.Fatal(err)
		}
		return rec.HitCount
	}

	// --- 1. Response-direction alert: remote 203.0.113.50:443 -> local ws-1:54321.
	send(sig("resp-1", "flow-resp-1", "203.0.113.50", 443, "192.0.2.21", 54321, 2999101, "ET INFO response direction test"))
	items := reviews("203.0.113.50")
	if len(items) != 1 || items[0].DstPort != 443 || items[0].TargetType != "raw_ip" || items[0].L4Proto != "tcp" {
		t.Fatalf("response-direction review must key on remote port 443: %+v", items)
	}
	ev := evidence(items[0])
	for k, want := range map[string]any{"src_ip": "192.0.2.21", "src_port": float64(54321), "dst_ip": "203.0.113.50", "dst_port": float64(443),
		"direction": correlator.SignalDirectionResponseNormalized, "sensor_flow_id": "flow-resp-1", "sid": float64(2999101)} {
		if ev[k] != want {
			t.Fatalf("response evidence %s = %v, want %v (%s)", k, ev[k], want, items[0].EvidenceJSON)
		}
	}
	// A second response from the same server to another ephemeral port
	// updates the same review (no per-ephemeral-port split).
	send(sig("resp-2", "flow-resp-2", "203.0.113.50", 443, "192.0.2.21", 54999, 2999101, "ET INFO response direction test"))
	items = reviews("203.0.113.50")
	if len(items) != 1 || items[0].DstPort != 443 || items[0].OccurrenceCount != 2 {
		t.Fatalf("second response alert must update the :443 review: %+v", items)
	}
	if ev := evidence(items[0]); ev["src_port"] != float64(54999) || ev["sensor_flow_id"] != "flow-resp-2" {
		t.Fatalf("updated evidence must carry the latest origin: %s", items[0].EvidenceJSON)
	}

	// --- 2. Outbound alert is unchanged: ws-1:40000 -> 198.51.100.70:8443.
	send(sig("out-1", "flow-out-1", "192.0.2.21", 40000, "198.51.100.70", 8443, 2999103, "ET POLICY outbound test"))
	items = reviews("198.51.100.70")
	if len(items) != 1 || items[0].DstPort != 8443 {
		t.Fatalf("outbound review: %+v", items)
	}
	ev = evidence(items[0])
	if ev["src_ip"] != "192.0.2.21" || ev["src_port"] != float64(40000) || ev["dst_port"] != float64(8443) || ev["sensor_flow_id"] != "flow-out-1" {
		t.Fatalf("outbound evidence: %s", items[0].EvidenceJSON)
	}
	if _, ok := ev["direction"]; ok {
		t.Fatalf("outbound alert must not be marked normalized: %s", items[0].EvidenceJSON)
	}

	// --- 3. A ":443" suppression matches response-direction alerts.
	sid443 := createSup(supBody("sid", "2999102", "203.0.113.60", 443))
	send(sig("resp-sup-1", "flow-resp-3", "203.0.113.60", 443, "192.0.2.21", 50123, 2999102, "ET INFO suppressed response"))
	send(sig("resp-sup-2", "flow-resp-4", "203.0.113.60", 443, "192.0.2.21", 50124, 2999102, "ET INFO suppressed response"))
	if got := reviews("203.0.113.60"); len(got) != 0 {
		t.Fatalf(":443 suppression must silence response-direction alerts: %+v", got)
	}
	if h := hits(sid443); h != 2 {
		t.Fatalf(":443 suppression hit_count = %d, want 2", h)
	}
	// A different remote port on the same server is not covered by :443.
	send(sig("resp-sup-3", "flow-resp-5", "203.0.113.60", 8080, "192.0.2.21", 50125, 2999102, "ET INFO suppressed response"))
	if got := reviews("203.0.113.60"); len(got) != 1 || got[0].DstPort != 8080 {
		t.Fatalf(":443 suppression must not cover remote port 8080: %+v", got)
	}
	if h := hits(sid443); h != 2 {
		t.Fatalf(":443 suppression hit_count after :8080 = %d, want 2", h)
	}

	// --- 4. signature_prefix suppression for a rotating-SID family.
	for name, body := range map[string]map[string]any{
		"empty prefix": supBody(suppression.MatchSignaturePrefix, "", "203.0.113.80", 443),
		"short prefix": supBody(suppression.MatchSignaturePrefix, "ET ", "203.0.113.80", 443),
		"3-rune":       supBody(suppression.MatchSignaturePrefix, "  ETT  ", "203.0.113.80", 443),
	} {
		if code, _, out := hc.do("POST", "triage-secret", "/api/v1/suppressions", "", body); code != http.StatusBadRequest {
			t.Fatalf("%s: want 400, got %d %v", name, code, out)
		}
	}
	prefixID := createSup(supBody(suppression.MatchSignaturePrefix, "et tor known tor relay", "203.0.113.80", 443))
	send(sig("tor-1", "flow-tor-1", "203.0.113.80", 443, "192.0.2.21", 51001, 2522000, "ET TOR Known Tor Relay/Router (Not Exit) Node Traffic group 1"))
	send(sig("tor-2", "flow-tor-2", "203.0.113.80", 443, "192.0.2.21", 51002, 2522146, "ET TOR Known Tor Relay/Router (Not Exit) Node Traffic group 74"))
	if got := reviews("203.0.113.80"); len(got) != 0 {
		t.Fatalf("signature_prefix must silence rotating SIDs: %+v", got)
	}
	if h := hits(prefixID); h != 2 {
		t.Fatalf("signature_prefix hit_count = %d, want 2", h)
	}
	send(sig("tor-3", "flow-tor-3", "203.0.113.80", 443, "192.0.2.21", 51003, 2522999, "ET TOR Known Tor Exit Node Traffic group 9"))
	send(sig("tor-4", "flow-tor-4", "203.0.113.80", 443, "192.0.2.21", 51004, 2013028, "ET POLICY curl User-Agent Outbound"))
	if got := reviews("203.0.113.80"); len(got) != 1 || got[0].DstPort != 443 || got[0].OccurrenceCount != 2 {
		t.Fatalf("non-matching signatures must still raise: %+v", got)
	}
	if h := hits(prefixID); h != 2 {
		t.Fatalf("signature_prefix hit_count after non-matching = %d, want 2", h)
	}
	sigs, err := st.ListExternalSignalsForHost(ctx, "net-p", "ws-1", 200, true)
	if err != nil {
		t.Fatal(err)
	}
	suppressedBy := map[string]string{}
	for _, s := range sigs {
		suppressedBy[s.SourceEventID] = s.SuppressedBy
	}
	if suppressedBy["tor-1"] != prefixID || suppressedBy["tor-2"] != prefixID || suppressedBy["tor-3"] != "" || suppressedBy["resp-sup-1"] != sid443 {
		t.Fatalf("suppressed_by forensics: %v", suppressedBy)
	}
	// MCP validates the same way.
	mcpBody := supBody(suppression.MatchSignaturePrefix, "ET", "203.0.113.81", 443)
	if out := callMCPRaw(t, mcpURL, "triage-secret", "tools/call", map[string]any{"name": "create_signal_suppression", "arguments": mcpBody}); out["error"] == nil {
		if res, _ := out["result"].(map[string]any); res == nil || res["isError"] != true {
			t.Fatalf("MCP short signature_prefix must fail: %v", out)
		}
	}
	mcpBody["match_value"] = "ET SCAN Suspicious"
	if txt := callMCPTool(t, mcpURL, "triage-secret", "create_signal_suppression", mcpBody); !strings.Contains(txt, "signature_prefix") {
		t.Fatalf("MCP signature_prefix create: %s", txt)
	}
	if txt := callMCPTool(t, mcpURL, "reader-secret", "list_signal_suppressions", map[string]any{"host_id": "ws-1"}); !strings.Contains(txt, "ET SCAN Suspicious") {
		t.Fatalf("MCP list signature_prefix: %s", txt)
	}

	// --- 5. Flow and L7 reviews carry src_ip / src_port / sensor_flow_id.
	flow := func(id string, srcPort int) protocol.TelemetryEvent {
		return protocol.TelemetryEvent{Kind: protocol.EventKindFlowSummary, EventID: id, SensorInstanceID: "ct-p", SensorRunID: "run-1",
			SensorFlowID: id, ObservedAt: now, Flow: &protocol.FlowSummary{SrcIP: "192.0.2.21", SrcPort: srcPort, DstIP: "198.51.100.90",
				DstPort: 443, L4Proto: "tcp", BytesOut: 4000, BytesIn: 9000, DurationSec: 5, StartedAt: now, EndedAt: now.Add(5 * time.Second), State: "closed"}}
	}
	send(flow("ct-flow-1", 41000))
	items = reviews("198.51.100.90")
	if len(items) != 1 || items[0].DstPort != 443 {
		t.Fatalf("raw-ip flow review: %+v", items)
	}
	ev = evidence(items[0])
	if ev["src_ip"] != "192.0.2.21" || ev["src_port"] != float64(41000) || ev["sensor_flow_id"] != "ct-flow-1" || ev["dst_ip"] != "198.51.100.90" {
		t.Fatalf("flow evidence: %s", items[0].EvidenceJSON)
	}
	send(flow("ct-flow-2", 41001))
	if items = reviews("198.51.100.90"); len(items) != 1 || items[0].OccurrenceCount < 2 {
		t.Fatalf("origin evidence must not split the dedup key: %+v", items)
	}
	send(protocol.TelemetryEvent{Kind: protocol.EventKindL7Observation, EventID: "l7-1", SensorInstanceID: "suricata-p", SensorRunID: "run-1",
		SensorFlowID: "l7-flow-1", ObservedAt: now, L7: &protocol.L7Observation{SrcIP: "192.0.2.21", SrcPort: 42000, DstIP: "198.51.100.91",
			DstPort: 443, L4Proto: "tcp", AppProto: "tls"}})
	items = reviews("198.51.100.91")
	if len(items) != 1 {
		t.Fatalf("no-SNI L7 review: %+v", items)
	}
	ev = evidence(items[0])
	if ev["src_ip"] != "192.0.2.21" || ev["src_port"] != float64(42000) || ev["sensor_flow_id"] != "l7-flow-1" {
		t.Fatalf("L7 evidence: %s", items[0].EvidenceJSON)
	}

	// --- 6. get_review_detail: no port-only fallback; exact sensor_flow_id correlates.
	respReview := reviews("203.0.113.50")[0]
	d := callMCPToolJSON(t, mcpURL, "reader-secret", "get_review_detail", map[string]any{"review_item_id": respReview.ID})
	ds, _ := d["external_signals"].([]any)
	if d["external_signals_match"] != store.SignalMatchTarget || len(ds) != 2 {
		t.Fatalf("target correlation: %v %v", d["external_signals_match"], ds)
	}
	for _, s := range ds {
		if s.(map[string]any)["indicator"] != "203.0.113.50" {
			t.Fatalf("unrelated signal attached to target review: %v", s)
		}
	}
	seedReview := func(target, evidenceJSON string) store.ReviewItemRecord {
		t.Helper()
		_, it, err := st.UpsertActiveReview(ctx, store.ReviewItemRecord{NetworkID: "net-p", HostID: "ws-1", TargetType: "raw_ip", Target: target,
			L4Proto: "tcp", DstPort: 443, TriggerReasons: []string{"raw_ip"}, RiskScore: 40, EvidenceDigest: "d-" + target,
			EvidenceJSON: evidenceJSON, CreatedAt: now, UpdatedAt: now})
		if err != nil {
			t.Fatal(err)
		}
		return *it
	}
	// Many unsuppressed tcp/443 signals of ws-1 exist in the window; a review
	// for another 443 target must not inherit any of them.
	portOnly := seedReview("198.51.100.200", `{}`)
	d = callMCPToolJSON(t, mcpURL, "reader-secret", "get_review_detail", map[string]any{"review_item_id": portOnly.ID})
	if d["external_signals_match"] != store.SignalMatchNone || len(d["external_signals"].([]any)) != 0 {
		t.Fatalf("port-only correlation must be gone: %v %v", d["external_signals_match"], d["external_signals"])
	}
	byFlow := seedReview("198.51.100.201", `{"sensor_flow_id":"flow-out-1"}`)
	d = callMCPToolJSON(t, mcpURL, "reader-secret", "get_review_detail", map[string]any{"review_item_id": byFlow.ID})
	ds, _ = d["external_signals"].([]any)
	if d["external_signals_match"] != store.SignalMatchSensorFlowID || len(ds) != 1 || ds[0].(map[string]any)["source_event_id"] != "out-1" {
		t.Fatalf("sensor_flow_id correlation: %v %v", d["external_signals_match"], ds)
	}
	code, _, rd := hc.do("GET", "reader-secret", "/api/v1/reviews/"+portOnly.ID, "", nil)
	if code != 200 || rd["external_signals_match"] != store.SignalMatchNone {
		t.Fatalf("REST review detail: %d %v", code, rd["external_signals_match"])
	}

	// --- 7. Flow timeline target lookup (bounded read path) on REST and MCP.
	code, _, fr := hc.do("GET", "reader-secret", "/api/v1/flows?network_id=net-p&target=198.51.100.90", "", nil)
	if fl, _ := fr["flows"].([]any); code != 200 || len(fl) != 2 {
		t.Fatalf("REST flow timeline by target: %d %v", code, fr)
	}
	// Domain target: an L7 SNI sighting is found via the sni column walk.
	send(protocol.TelemetryEvent{Kind: protocol.EventKindL7Observation, EventID: "l7-2", SensorInstanceID: "suricata-p", SensorRunID: "run-1",
		SensorFlowID: "l7-flow-2", ObservedAt: now, L7: &protocol.L7Observation{SrcIP: "192.0.2.21", SrcPort: 42001, DstIP: "198.51.100.92",
			DstPort: 443, L4Proto: "tcp", AppProto: "tls", SNI: "timeline.example.com"}})
	code, _, fr = hc.do("GET", "reader-secret", "/api/v1/flows?network_id=net-p&target=timeline.example.com", "", nil)
	if fl, _ := fr["flows"].([]any); code != 200 || len(fl) != 1 || fl[0].(map[string]any)["dst_ip"] != "198.51.100.92" {
		t.Fatalf("REST flow timeline by domain target: %d %v", code, fr)
	}
	if txt := callMCPTool(t, mcpURL, "reader-secret", "get_flow_timeline", map[string]any{"network_id": "net-p", "target": "198.51.100.90"}); !strings.Contains(txt, "ct-flow-2") {
		t.Fatalf("MCP flow timeline by target: %s", txt)
	}
}

// callMCPToolJSON calls an MCP tool and decodes its JSON text content.
func callMCPToolJSON(t *testing.T, url, token, name string, args any) map[string]any {
	t.Helper()
	out := callMCPRaw(t, url, token, "tools/call", map[string]any{"name": name, "arguments": args})
	if out["error"] != nil {
		t.Fatalf("%s: rpc error %v", name, out["error"])
	}
	res, _ := out["result"].(map[string]any)
	content, _ := res["content"].([]any)
	if len(content) != 1 {
		t.Fatalf("%s: unexpected result %v", name, out)
	}
	text, _ := content[0].(map[string]any)["text"].(string)
	var m map[string]any
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		t.Fatalf("%s: decode %v: %s", name, err, text)
	}
	return m
}

// ---------------------------------------------------------------- bounded flow reads

type blockingFlowLister struct{}

func (blockingFlowLister) ListFlowTimeline(ctx context.Context, _ store.FlowTimelineQuery) ([]store.FlowSummaryRecord, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestFlowTimelineReadTimeout(t *testing.T) {
	start := time.Now()
	_, err := store.ListFlowTimelineBounded(context.Background(), blockingFlowLister{}, store.FlowTimelineQuery{NetworkIDs: []string{"net-p"}}, 20*time.Millisecond)
	if !errors.Is(err, store.ErrReadTimeout) {
		t.Fatalf("want ErrReadTimeout, got %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("bounded read did not return promptly")
	}
	// A caller cancellation is not reported as a server-side timeout.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := store.ListFlowTimelineBounded(cctx, blockingFlowLister{}, store.FlowTimelineQuery{}, time.Minute); err == nil || errors.Is(err, store.ErrReadTimeout) {
		t.Fatalf("caller cancel: %v", err)
	}
	if store.FlowTimelineReadTimeout <= 0 || store.FlowTimelineReadTimeout > time.Minute {
		t.Fatalf("FlowTimelineReadTimeout = %s", store.FlowTimelineReadTimeout)
	}
}

// ---------------------------------------------------------------- migration 0011 -> 0012 (PostgreSQL)

func pgSchemaAt0011(t *testing.T, pgDSN string) (string, *pgx.Conn) {
	t.Helper()
	ctx := context.Background()
	schema := "exitward_m12_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	admin, err := pgx.Connect(ctx, pgDSN)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	_ = admin.Close(ctx)
	t.Cleanup(func() {
		if c, err := pgx.Connect(context.Background(), pgDSN); err == nil {
			_, _ = c.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE")
			_ = c.Close(context.Background())
		}
	})
	scoped := withPGSearchPath(pgDSN, schema)
	conn, err := pgx.Connect(ctx, scoped)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	if _, err := conn.Exec(ctx, `CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, sha256 TEXT NOT NULL, applied_at TIMESTAMPTZ NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	entries, err := store.MigrationsFS.ReadDir("migrations/postgres")
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range entries {
		name := ent.Name()
		if name >= "0012" {
			continue
		}
		body, err := store.MigrationsFS.ReadFile("migrations/postgres/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Exec(ctx, string(body)); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
		if _, err := conn.Exec(ctx, `INSERT INTO schema_migrations VALUES ($1, $2, $3)`, name, store.SHA256Hex(body), time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	return scoped, conn
}

func pgSuppressionConstraints(t *testing.T, conn *pgx.Conn) string {
	t.Helper()
	rows, err := conn.Query(context.Background(), `SELECT conname || '=' || pg_get_constraintdef(oid) FROM pg_constraint
		WHERE conrelid = 'signal_suppressions'::regclass AND contype = 'c' ORDER BY conname`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return strings.Join(out, "\n")
}

// TestTriageP1MigrationPostgres upgrades a populated PostgreSQL schema from
// 0011 to 0012_triage_p1_indexes_and_prefix: every suppression survives
// unchanged, signature_prefix inserts succeed while unknown match kinds stay
// rejected, an unrelated site CHECK survives, the flow_summaries target
// indexes exist, and a missing or duplicated original constraint makes the
// migration fail closed.
func TestTriageP1MigrationPostgres(t *testing.T) {
	pgDSN := os.Getenv("EXITWARD_TEST_PG_DSN")
	if pgDSN == "" {
		t.Skip("EXITWARD_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	scoped, conn := pgSchemaAt0011(t, pgDSN)
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	insert := `INSERT INTO signal_suppressions (id, network_id, source, match_kind, match_value, scope_type, scope_id, target_type, target_value, l4_proto, dst_port, reason, created_by, created_at, hit_count)
		VALUES ($1, 'net-a', 'suricata', $2, $3, 'host', 'ws-1', 'ip', '203.0.113.9', 'tcp', 443, 'seed', 'test', $4, $5)`
	for i, row := range [][]any{{"s1", "sid", "2013028", at, 7}, {"s2", "scenario_exact", "crowdsecurity/ssh-bf", at, 0}} {
		if _, err := conn.Exec(ctx, insert, row...); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
	}
	if _, err := conn.Exec(ctx, `ALTER TABLE signal_suppressions ADD CONSTRAINT site_no_generic CHECK (source <> 'generic')`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, insert, "p0", "signature_prefix", "ET TOR Known", at, 0); err == nil {
		t.Fatal("signature_prefix accepted before 0012")
	}
	dump := func() string {
		rows, err := conn.Query(ctx, `SELECT id || '|' || match_kind || '|' || match_value || '|' || target_value || '|' || dst_port::text || '|' || hit_count::text || '|' || created_at::text FROM signal_suppressions ORDER BY id`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		return strings.Join(out, "\n")
	}
	before := dump()
	st, err := factory.Open(ctx, config.DatabaseConfig{Driver: "postgres", DSN: scoped, MaxOpenConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate 0011 -> 0012: %v", err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if after := dump(); after != before {
		t.Fatalf("suppressions changed:\nbefore %s\nafter  %s", before, after)
	}
	cons := pgSuppressionConstraints(t, conn)
	if !strings.Contains(cons, "site_no_generic=CHECK ((source <> 'generic'::text))") ||
		!strings.Contains(cons, "signal_suppressions_match_kind_check=CHECK ((match_kind = ANY (ARRAY['sid'::text, 'scenario_exact'::text, 'signature_prefix'::text])))") ||
		strings.Count(cons, "match_kind = ANY") != 1 {
		t.Fatalf("constraints after 0012:\n%s", cons)
	}
	if _, err := conn.Exec(ctx, insert, "p1", "signature_prefix", "ET TOR Known Tor Relay", at, 0); err != nil {
		t.Fatalf("signature_prefix insert after 0012: %v", err)
	}
	if _, err := conn.Exec(ctx, insert, "x1", "regex", ".*", at, 0); err == nil {
		t.Fatal("unknown match_kind accepted after 0012")
	}
	var idx int
	if err := conn.QueryRow(ctx, `SELECT COUNT(*) FROM pg_indexes WHERE schemaname = current_schema() AND tablename = 'flow_summaries'
		AND indexname IN ('idx_flows_dst', 'idx_flows_domain', 'idx_flow_summaries_net_sni_started', 'idx_flow_summaries_net_http_host_started')`).Scan(&idx); err != nil || idx != 4 {
		t.Fatalf("flow_summaries target indexes: %d %v", idx, err)
	}
	if err := conn.QueryRow(ctx, `SELECT COUNT(*) FROM pg_indexes WHERE schemaname = current_schema() AND tablename = 'signal_suppressions'
		AND indexname IN ('idx_sigsup_match', 'idx_sigsup_expiry')`).Scan(&idx); err != nil || idx != 2 {
		t.Fatalf("signal_suppressions indexes: %d %v", idx, err)
	}
	// The store API reads the upgraded row and matches it.
	sups, err := st.ListActiveSignalSuppressions(ctx, "net-a", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	var prefix *store.SignalSuppressionRecord
	for i := range sups {
		if sups[i].ID == "p1" {
			prefix = &sups[i]
		}
	}
	if prefix == nil || !suppression.Matches(*prefix, suppression.Candidate{Source: "suricata", Scenario: "SID:2522146 ET TOR Known Tor Relay/Router group 74",
		NetworkID: "net-a", Host: &store.HostRecord{ID: "ws-1"}, IPs: []string{"203.0.113.9"}, L4Proto: "tcp", DstPort: 443}) {
		t.Fatalf("signature_prefix suppression after 0012: %+v", prefix)
	}

	for name, prep := range map[string]string{
		"missing":   `ALTER TABLE signal_suppressions DROP CONSTRAINT signal_suppressions_match_kind_check`,
		"duplicate": `ALTER TABLE signal_suppressions ADD CONSTRAINT dup_match_kind CHECK (match_kind IN ('sid', 'scenario_exact'))`,
	} {
		t.Run(name, func(t *testing.T) {
			scoped, conn := pgSchemaAt0011(t, pgDSN)
			if _, err := conn.Exec(ctx, prep); err != nil {
				t.Fatal(err)
			}
			beforeCons := pgSuppressionConstraints(t, conn)
			st, err := factory.Open(ctx, config.DatabaseConfig{Driver: "postgres", DSN: scoped, MaxOpenConns: 2})
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			if err := st.Migrate(ctx); err == nil || !strings.Contains(err.Error(), "expected exactly one") {
				t.Fatalf("0012 must fail closed (%s): %v", name, err)
			}
			if got := pgSuppressionConstraints(t, conn); got != beforeCons {
				t.Fatalf("failed migration changed constraints:\n%s\nvs\n%s", got, beforeCons)
			}
			var n int
			if err := conn.QueryRow(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = '0012_triage_p1_indexes_and_prefix.sql'`).Scan(&n); err != nil || n != 0 {
				t.Fatalf("0012 recorded after failure: %d %v", n, err)
			}
		})
	}
}
