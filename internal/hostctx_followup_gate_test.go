package integration_test

// Issue #11 follow-up regressions (SQLite + PostgreSQL via
// EXITWARD_TEST_PG_DSN): shared-notes concurrency between the host profile
// and host context paths, SQL-level signal correlation before LIMIT, strict
// port-tier protocol matching, event-time review updated_at, MCP envelope
// sizing (request id bound, real-id trimming, get_host context once, evidence
// truncation), SID attribution, and strict REST / MCP argument decoding.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/mcp"
	"github.com/bearice/exitward/internal/store"
)

func TestHostContextFollowupGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) {
			t.Run("notes_concurrency", func(t *testing.T) { runNotesConcurrency(t, st) })
			t.Run("signal_correlation", func(t *testing.T) { runSignalCorrelation(t, st) })
			t.Run("event_time_updated_at", func(t *testing.T) { runEventTimeUpdatedAt(t, st) })
			t.Run("mcp_sizing", func(t *testing.T) { runMCPSizing(t, st) })
			t.Run("strict_decoding", func(t *testing.T) { runStrictDecoding(t, st) })
		})
	}
}

func (e *hcEnv) tick(d time.Duration) {
	n := e.clock.Load().Add(d)
	e.clock.Store(&n)
}

// ---------------------------------------------------------------- P1: shared notes

func runNotesConcurrency(t *testing.T, st store.Store) {
	ctx := context.Background()
	e := newHCEnv(t, st)
	const hostID = "mac-02005e10ab01"
	if err := st.UpsertHost(ctx, store.HostRecord{ID: hostID, NetworkID: "net-p", DisplayName: "Observed", Role: "workstation", Mode: "observe"}); err != nil {
		t.Fatal(err)
	}
	ctxPath := "/api/v1/hosts/net-p/" + hostID + "/context"
	profPath := "/api/v1/hosts/net-p/" + hostID + "/profile"
	ts := func(tm time.Time) string { return tm.UTC().Format(time.RFC3339Nano) }

	// A display-name-only profile edit leaves context_version alone.
	h0 := hostCtx(t, st, hostID)
	e.tick(time.Second)
	if code, _, body := e.hc.do("POST", "admin-secret", profPath, "", map[string]any{"display_name": "Renamed", "expected_updated_at": ts(h0.UpdatedAt)}); code != 200 {
		t.Fatalf("profile rename: %d %v", code, body)
	}
	h1 := hostCtx(t, st, hostID)
	if h1.ContextVersion != h0.ContextVersion || !h1.UpdatedAt.After(h0.UpdatedAt) {
		t.Fatalf("rename: context_version %d->%d updated_at %v->%v", h0.ContextVersion, h1.ContextVersion, h0.UpdatedAt, h1.UpdatedAt)
	}

	// Interleaving 1: profile notes edit, then a context edit carrying the
	// pre-edit context_version -> 409, profile notes kept.
	e.tick(time.Second)
	if code, _, body := e.hc.do("POST", "admin-secret", profPath, "", map[string]any{"notes": "from profile", "expected_updated_at": ts(h1.UpdatedAt)}); code != 200 {
		t.Fatalf("profile notes: %d %v", code, body)
	}
	h2 := hostCtx(t, st, hostID)
	if h2.ContextVersion != h1.ContextVersion+1 || h2.Notes != "from profile" || !h2.UpdatedAt.After(h1.UpdatedAt) {
		t.Fatalf("profile notes must advance context_version and updated_at: %+v", h2)
	}
	e.tick(time.Second)
	code, _, body := e.hc.do("PUT", "triage-secret", ctxPath, "", map[string]any{"context": map[string]any{"summary": "stale"}, "notes": "from context",
		"expected_context_version": h1.ContextVersion, "reason": "stale context write"})
	if code != http.StatusConflict {
		t.Fatalf("stale context write after profile notes: %d %v", code, body)
	}
	if h := hostCtx(t, st, hostID); h.Notes != "from profile" || h.ContextVersion != h2.ContextVersion || ctxField(h).Summary != "" {
		t.Fatalf("stale context write clobbered: %+v", h)
	}

	// Interleaving 2: context edit (no notes), then a profile edit carrying the
	// pre-edit updated_at -> 409, context-path state kept.
	e.tick(time.Second)
	code, _, body = e.hc.do("PUT", "triage-secret", ctxPath, "", map[string]any{"context": map[string]any{"summary": "fresh"},
		"expected_context_version": h2.ContextVersion, "reason": "context write"})
	if code != 200 {
		t.Fatalf("context write: %d %v", code, body)
	}
	h3 := hostCtx(t, st, hostID)
	if !h3.UpdatedAt.After(h2.UpdatedAt) || h3.ContextVersion != h2.ContextVersion+1 || h3.Notes != "from profile" {
		t.Fatalf("context write must advance updated_at and keep notes: %+v", h3)
	}
	e.tick(time.Second)
	code, _, body = e.hc.do("POST", "admin-secret", profPath, "", map[string]any{"notes": "stale profile", "expected_updated_at": ts(h2.UpdatedAt)})
	if code != http.StatusConflict {
		t.Fatalf("stale profile write after context edit: %d %v", code, body)
	}
	if h := hostCtx(t, st, hostID); h.Notes != "from profile" || ctxField(h).Summary != "fresh" || h.ContextVersion != h3.ContextVersion {
		t.Fatalf("stale profile write clobbered: %+v", h)
	}

	// Context-path notes edit also advances updated_at, so a profile writer
	// holding h3 is rejected too.
	e.tick(time.Second)
	if code, _, body := e.hc.do("PUT", "triage-secret", ctxPath, "", map[string]any{"notes": "context notes",
		"expected_context_version": h3.ContextVersion, "reason": "notes via context"}); code != 200 {
		t.Fatalf("context notes write: %d %v", code, body)
	}
	if code, _, _ := e.hc.do("POST", "admin-secret", profPath, "", map[string]any{"notes": "x", "expected_updated_at": ts(h3.UpdatedAt)}); code != http.StatusConflict {
		t.Fatalf("profile write with pre-notes updated_at: %d", code)
	}
	if h := hostCtx(t, st, hostID); h.Notes != "context notes" || ctxField(h).Summary != "fresh" {
		t.Fatalf("notes after context-path edit: %+v", h)
	}

	// YAML seed stays explicit: static ws-1 keeps its seeded notes/context at
	// context_version 0 until an operator edit, and a re-seed never bumps it.
	ws1 := hostCtx(t, st, "ws-1")
	if ws1.ContextVersion != 0 || ws1.Notes != "yaml note ws-1" || ctxField(ws1).Summary != "YAML summary ws-1" {
		t.Fatalf("YAML seed: %+v", ws1)
	}
	if err := e.cor.SeedStaticInventory(ctx); err != nil {
		t.Fatal(err)
	}
	if again := hostCtx(t, st, "ws-1"); again.ContextVersion != 0 || again.Notes != "yaml note ws-1" {
		t.Fatalf("re-seed changed YAML-owned host: %+v", again)
	}
}

// ---------------------------------------------------------------- P1/P2: correlation

func runSignalCorrelation(t *testing.T, st store.Store) {
	ctx := context.Background()
	e := newHCEnv(t, st)
	at := time.Now().UTC().Add(-90 * time.Minute).Truncate(time.Second)
	review := func(target, proto string, port int) *store.ReviewItemRecord {
		t.Helper()
		_, it, err := st.UpsertActiveReview(ctx, store.ReviewItemRecord{NetworkID: "net-p", HostID: "ws-1", TargetType: "raw_ip", Target: target,
			L4Proto: proto, DstPort: port, TriggerReasons: []string{"raw_ip"}, RiskScore: 40, EvidenceDigest: "d-" + target, EvidenceJSON: `{}`,
			CreatedAt: at, UpdatedAt: at})
		if err != nil {
			t.Fatal(err)
		}
		return it
	}
	n := 0
	sig := func(indicator, proto string, port int, obs time.Time) string {
		t.Helper()
		n++
		id := fmt.Sprintf("corr-%d", n)
		raw := map[string]any{"dst_ip": indicator, "dst_port": port}
		if proto != "" {
			raw["l4_proto"] = proto
		}
		rawSum, _ := json.Marshal(raw)
		if _, err := st.InsertExternalSignal(ctx, store.ExternalSignalRecord{AgentID: "gw-p", SensorInstanceID: "s-corr", SensorRunID: "r", SourceEventID: id,
			NetworkID: "net-p", HostID: "ws-1", Source: "suricata", SignalType: "ids_alert", Indicator: indicator, Severity: "medium",
			SignatureOrScenario: "SID:1 " + id, RawSummaryJSON: string(rawSum), ObservedAt: obs}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	detail := func(id string) (string, []any) {
		t.Helper()
		d := e.mustMCP(t, "reader-secret", "get_review_detail", map[string]any{"review_item_id": id})
		ds, _ := d["external_signals"].([]any)
		m, _ := d["external_signals_match"].(string)
		return m, ds
	}

	// 1. One TCP/443 target signal, then 520 NEWER unrelated UDP/53 signals in
	//    the same window: the target signal must still be returned.
	target := review("203.0.113.80", "tcp", 443)
	want := sig("203.0.113.80", "tcp", 443, at.Add(time.Minute))
	for i := 0; i < 520; i++ {
		sig(fmt.Sprintf("198.51.100.%d", i%250+1), "udp", 53, at.Add(2*time.Minute+time.Duration(i)*time.Millisecond))
	}
	if m, ds := detail(target.ID); m != "target" || len(ds) != 1 || ds[0].(map[string]any)["source_event_id"] != want {
		t.Fatalf("target signal hidden by newer noise: match=%s n=%d", m, len(ds))
	}
	// The cap still applies (newest first) when many signals match the target.
	for i := 0; i < 25; i++ {
		sig("203.0.113.80", "tcp", 443, at.Add(3*time.Minute+time.Duration(i)*time.Second))
	}
	if m, ds := detail(target.ID); m != "target" || len(ds) != store.ReviewSignalLimit ||
		!parseTS(ds[0].(map[string]any)["observed_at"]).After(parseTS(ds[len(ds)-1].(map[string]any)["observed_at"])) {
		t.Fatalf("target cap/order: match=%s n=%d", m, len(ds))
	}

	// 2. Port tier requires both protocols non-empty and equal.
	portR := review("198.51.100.251", "tcp", 7777)
	sig("192.0.2.250", "", 7777, at.Add(time.Minute))    // signal proto empty
	sig("192.0.2.251", "udp", 7777, at.Add(time.Minute)) // protocol mismatch
	if m, ds := detail(portR.ID); m != "none" || len(ds) != 0 {
		t.Fatalf("empty/mismatched proto must not port-match: match=%s %v", m, ds)
	}
	ok := sig("192.0.2.252", "TCP", 7777, at.Add(time.Minute))
	if m, ds := detail(portR.ID); m != "port" || len(ds) != 1 || ds[0].(map[string]any)["source_event_id"] != ok {
		t.Fatalf("same proto/port must port-match: match=%s %v", m, ds)
	}
	anyR := review("198.51.100.252", "any", 7777) // review without a concrete protocol
	if m, ds := detail(anyR.ID); m != "none" || len(ds) != 0 {
		t.Fatalf("review proto any must not port-match: match=%s %v", m, ds)
	}
	// Go-side matcher agrees.
	r := store.ReviewItemRecord{L4Proto: "tcp", DstPort: 7777}
	for _, c := range []struct {
		raw  string
		want bool
	}{{`{"dst_port":7777,"l4_proto":"tcp"}`, true}, {`{"dst_port":7777}`, false}, {`{"dst_port":7777,"l4_proto":"udp"}`, false}, {`{"dst_port":"7777","l4_proto":"tcp"}`, false}} {
		if got := store.SignalMatchesPort(r, store.ExternalSignalRecord{RawSummaryJSON: c.raw}); got != c.want {
			t.Fatalf("SignalMatchesPort(%s) = %v", c.raw, got)
		}
	}
	if store.SignalMatchesPort(store.ReviewItemRecord{DstPort: 7777}, store.ExternalSignalRecord{RawSummaryJSON: `{"dst_port":7777}`}) {
		t.Fatal("empty review and signal proto must not match")
	}
}

// ---------------------------------------------------------------- P2: event-time updated_at

func runEventTimeUpdatedAt(t *testing.T, st store.Store) {
	ctx := context.Background()
	e := newHCEnv(t, st)
	t0 := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	rec := store.ReviewItemRecord{NetworkID: "net-p", HostID: "ws-1", TargetType: "raw_ip", Target: "203.0.113.90", L4Proto: "tcp", DstPort: 443,
		TriggerReasons: []string{"raw_ip"}, RiskScore: 40, EvidenceDigest: "d1", EvidenceJSON: `{}`, CreatedAt: t0, UpdatedAt: t0}
	_, it, err := st.UpsertActiveReview(ctx, rec)
	if err != nil {
		t.Fatal(err)
	}
	if !it.UpdatedAt.Equal(t0) {
		t.Fatalf("%s: delayed first observation updated_at = %v, want event time %v", st.Driver(), it.UpdatedAt, t0)
	}
	// A late, older observation never moves updated_at backwards; a newer one advances it.
	rec.CreatedAt, rec.UpdatedAt = t0.Add(-time.Hour), t0.Add(-time.Hour)
	if _, it, err = st.UpsertActiveReview(ctx, rec); err != nil || !it.UpdatedAt.Equal(t0) {
		t.Fatalf("older re-observation: %v %v", it.UpdatedAt, err)
	}
	// Identical correlation window on both dialects: a signal 20 min after the
	// event (outside created_at-15m .. updated_at+15m) is excluded even
	// though it is long before the wall-clock upsert time.
	sigAt := func(id string, obs time.Time) {
		raw, _ := json.Marshal(map[string]any{"dst_ip": "203.0.113.90", "dst_port": 443, "l4_proto": "tcp"})
		if _, err := st.InsertExternalSignal(ctx, store.ExternalSignalRecord{AgentID: "gw-p", SensorInstanceID: "s-et", SensorRunID: "r", SourceEventID: id,
			NetworkID: "net-p", HostID: "ws-1", Source: "suricata", SignalType: "ids_alert", Indicator: "203.0.113.90", Severity: "medium",
			SignatureOrScenario: id, RawSummaryJSON: string(raw), ObservedAt: obs}); err != nil {
			t.Fatal(err)
		}
	}
	sigAt("et-in", t0.Add(10*time.Minute))
	sigAt("et-out", t0.Add(20*time.Minute))
	d := e.mustMCP(t, "reader-secret", "get_review_detail", map[string]any{"review_item_id": it.ID})
	ds := d["external_signals"].([]any)
	if len(ds) != 1 || ds[0].(map[string]any)["source_event_id"] != "et-in" || !parseTS(d["item"].(map[string]any)["updated_at"]).Equal(t0) {
		t.Fatalf("%s: event-time window: %v updated_at=%v", st.Driver(), ds, d["item"].(map[string]any)["updated_at"])
	}
	rec.CreatedAt, rec.UpdatedAt = t0.Add(10*time.Minute), t0.Add(10*time.Minute)
	if _, it, err = st.UpsertActiveReview(ctx, rec); err != nil || !it.UpdatedAt.Equal(t0.Add(10*time.Minute)) {
		t.Fatalf("newer re-observation: %v %v", it.UpdatedAt, err)
	}
	got, err := st.GetReviewDetail(ctx, []string{"net-p"}, it.ID)
	if err != nil || !got.Item.UpdatedAt.Equal(t0.Add(10*time.Minute)) || !got.Item.CreatedAt.Equal(t0) {
		t.Fatalf("persisted times: %+v %v", got, err)
	}
}

// ---------------------------------------------------------------- P2: MCP sizing

// rawMCP posts a raw JSON-RPC body and returns the raw response bytes.
func rawMCP(t *testing.T, url, token string, payload []byte) []byte {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("MCP-Protocol-Version", mcp.ProtocolVersion)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Origin", "https://console.example.invalid")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return b
}

func toolCallPayload(id json.RawMessage, tool string, args any) []byte {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}})
	return b
}

func runMCPSizing(t *testing.T, st store.Store) {
	ctx := context.Background()
	e := newHCEnv(t, st)
	url := e.srv.URL + "/mcp"
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	for i := 0; i < 60; i++ {
		ev, _ := json.Marshal(map[string]any{"signature": fmt.Sprintf("s%d", i), "blob": strings.Repeat(`\"`, 1500)})
		if _, _, err := st.UpsertActiveReview(ctx, store.ReviewItemRecord{NetworkID: "net-p", HostID: "ws-1", TargetType: "raw_ip",
			Target: fmt.Sprintf("198.51.100.%d", i+1), L4Proto: "tcp", DstPort: 443, TriggerReasons: []string{"raw_ip"}, RiskScore: 50,
			EvidenceDigest: fmt.Sprintf("d%d", i), EvidenceJSON: string(ev), CreatedAt: base.Add(time.Duration(i) * time.Second), UpdatedAt: base.Add(time.Duration(i) * time.Second)}); err != nil {
			t.Fatal(err)
		}
	}
	// A request id of exactly maxRPCIDBytes (4096) is accepted, echoed, and
	// the trimmed page still fits 64 KiB with that id in the envelope.
	idStr := `"` + strings.Repeat(`\\`, 2047) + `"` // 2 + 2*2047 = 4096 bytes
	if len(idStr) != 4096 {
		t.Fatalf("id len %d", len(idStr))
	}
	resp := rawMCP(t, url, "reader-secret", toolCallPayload(json.RawMessage(idStr), "list_review_items", map[string]any{"network_id": "net-p", "limit": 200, "compact": false}))
	var out struct {
		ID     json.RawMessage `json:"id"`
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
		Error *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(resp, &out); err != nil || out.Error != nil || len(resp) > 64*1024 || string(out.ID) != idStr || len(out.Result.Content) != 1 {
		t.Fatalf("4096-byte id: len=%d err=%v rpcErr=%+v", len(resp), err, out.Error)
	}
	var page map[string]any
	_ = json.Unmarshal([]byte(out.Result.Content[0].Text), &page)
	if page["truncated"] != true || len(page["items"].([]any)) == 0 || page["next_cursor"] == "" {
		t.Fatalf("4096-byte id page: truncated=%v n=%d", page["truncated"], len(page["items"].([]any)))
	}
	// An oversized id is rejected before dispatch with -32600 and id null.
	big := `"` + strings.Repeat("x", 4095) + `"`
	resp = rawMCP(t, url, "reader-secret", toolCallPayload(json.RawMessage(big), "list_review_items", map[string]any{"network_id": "net-p"}))
	var rej map[string]any
	if err := json.Unmarshal(resp, &rej); err != nil || len(resp) > 1024 || rej["id"] != nil || rej["error"].(map[string]any)["code"] != float64(-32600) {
		t.Fatalf("oversized id: len=%d %s", len(resp), resp)
	}
	if _, present := rej["id"]; !present {
		t.Fatalf("oversized id response must carry id null: %s", resp)
	}

	// get_host with a ~16 KiB backslash-heavy context and 2 KiB notes fits,
	// and returns the context exactly once (host.context).
	var svcs []map[string]any
	for i := 0; i < 32; i++ {
		svcs = append(svcs, map[string]any{"name": fmt.Sprintf("svc-%d", i), "description": strings.Repeat(`\`, 216)})
	}
	c := map[string]any{"summary": strings.Repeat(`\`, 400), "triage_guidance": strings.Repeat(`\`, 300), "services": svcs}
	h := hostCtx(t, st, "ws-2")
	if code, _, body := e.hc.do("PUT", "triage-secret", "/api/v1/hosts/net-p/ws-2/context", "", map[string]any{"context": c, "notes": strings.Repeat(`\`, 2000),
		"expected_context_version": h.ContextVersion, "reason": "size test"}); code != 200 {
		t.Fatalf("seed big context: %d %v", code, body)
	}
	if n := len(hostCtx(t, st, "ws-2").Context); n < 15*1024 {
		t.Fatalf("context only %d bytes; test needs ~16 KiB", n)
	}
	resp = rawMCP(t, url, "reader-secret", toolCallPayload(json.RawMessage(idStr), "get_host", map[string]any{"network_id": "net-p", "host_id": "ws-2"}))
	out.Error = nil
	if err := json.Unmarshal(resp, &out); err != nil || out.Error != nil || len(resp) > 64*1024 {
		t.Fatalf("get_host big context: len=%d err=%v rpc=%+v", len(resp), err, out.Error)
	}
	var gh map[string]any
	_ = json.Unmarshal([]byte(out.Result.Content[0].Text), &gh)
	if _, dup := gh["context"]; dup || gh["host"].(map[string]any)["context"] == nil {
		t.Fatalf("get_host must return context once (host.context): keys=%v", gh)
	}

	// get_review_detail with ~70 KB evidence is truncated with metadata.
	evBig, _ := json.Marshal(map[string]any{"signature": "huge", "blob": strings.Repeat("ab", 35000)})
	_, huge, err := st.UpsertActiveReview(ctx, store.ReviewItemRecord{NetworkID: "net-p", HostID: "ws-1", TargetType: "raw_ip", Target: "203.0.113.99",
		L4Proto: "tcp", DstPort: 443, TriggerReasons: []string{"raw_ip"}, RiskScore: 60, EvidenceDigest: "huge", EvidenceJSON: string(evBig), CreatedAt: base, UpdatedAt: base})
	if err != nil {
		t.Fatal(err)
	}
	stored, err := st.GetReviewDetail(ctx, []string{"net-p"}, huge.ID) // JSONB may re-serialize evidence
	if err != nil {
		t.Fatal(err)
	}
	evStored := stored.Item.EvidenceJSON
	resp = rawMCP(t, url, "reader-secret", toolCallPayload(json.RawMessage(idStr), "get_review_detail", map[string]any{"review_item_id": huge.ID}))
	out.Error = nil
	if err := json.Unmarshal(resp, &out); err != nil || out.Error != nil || len(resp) > 64*1024 {
		t.Fatalf("get_review_detail huge evidence: len=%d err=%v rpc=%+v", len(resp), err, out.Error)
	}
	var rd map[string]any
	_ = json.Unmarshal([]byte(out.Result.Content[0].Text), &rd)
	prev, _ := rd["item"].(map[string]any)["evidence_json"].(string)
	if rd["evidence_truncated"] != true || rd["evidence_bytes"] != float64(len(evStored)) || len(evStored) < 70000 || rd["evidence_hint"] == nil ||
		len(prev) < 32*1024 || len(prev) >= len(evStored) || !strings.HasPrefix(evStored, prev) {
		t.Fatalf("evidence truncation: truncated=%v bytes=%v preview=%d", rd["evidence_truncated"], rd["evidence_bytes"], len(prev))
	}
	// A small review is returned untouched (no truncation flags).
	_, sm, err := st.UpsertActiveReview(ctx, store.ReviewItemRecord{NetworkID: "net-p", HostID: "ws-1", TargetType: "raw_ip", Target: "203.0.113.98",
		L4Proto: "tcp", DstPort: 443, TriggerReasons: []string{"raw_ip"}, RiskScore: 10, EvidenceDigest: "small", EvidenceJSON: `{"signature":"small"}`, CreatedAt: base, UpdatedAt: base})
	if err != nil {
		t.Fatal(err)
	}
	if sd := e.mustMCP(t, "reader-secret", "get_review_detail", map[string]any{"review_item_id": sm.ID}); sd["evidence_truncated"] != nil ||
		!strings.Contains(sd["item"].(map[string]any)["evidence_json"].(string), `"small"`) {
		t.Fatalf("small review must be untouched: %v", sd["evidence_truncated"])
	}
}

// ---------------------------------------------------------------- P3 + P2: strict decoding, SID note

func runStrictDecoding(t *testing.T, st store.Store) {
	ctx := context.Background()
	e := newHCEnv(t, st)
	h := hostCtx(t, st, "ws-2")
	auditsBefore := e.audits(t, "update_host_context")
	for _, body := range []string{
		fmt.Sprintf(`{"context":{"summary":"smuggled"},"expected_context_version":%d,"reason":"r"} {}`, h.ContextVersion),
		fmt.Sprintf(`{"context":{"summary":"smuggled"},"expected_context_version":%d,"reason":"r"} garbage`, h.ContextVersion),
	} {
		req, _ := http.NewRequest("PUT", e.srv.URL+"/api/v1/hosts/net-p/ws-2/context", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer triage-secret")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("trailing JSON body %q: %d", body, resp.StatusCode)
		}
	}
	if after := hostCtx(t, st, "ws-2"); after.ContextVersion != h.ContextVersion || ctxField(after).Summary == "smuggled" || e.audits(t, "update_host_context") != auditsBefore {
		t.Fatalf("trailing JSON body mutated host or audit: %+v", after)
	}
	// A single value with trailing whitespace is still fine.
	req, _ := http.NewRequest("PUT", e.srv.URL+"/api/v1/hosts/net-p/ws-2/context",
		strings.NewReader(fmt.Sprintf(`{"context":{"summary":"ok"},"expected_context_version":%d,"reason":"r"}`+"\n\t ", h.ContextVersion)))
	req.Header.Set("Authorization", "Bearer triage-secret")
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 200 {
		t.Fatalf("single value + whitespace: %v %v", resp.StatusCode, err)
	}

	// MCP argument type mismatches are -32602 invalid params.
	for tool, args := range map[string]map[string]any{
		"list_review_items": {"network_id": "net-p", "status": 123},
		"summarize_reviews": {"network_id": "net-p", "top_n": "many"},
		"get_host":          {"network_id": "net-p", "host_id": 7},
	} {
		if _, errObj := e.mcpResult(t, "reader-secret", tool, args); errObj == nil || errObj["code"] != float64(-32602) {
			t.Fatalf("%s type mismatch: %v", tool, errObj)
		}
	}
	// sort is an alias of order; conflicting values are rejected.
	if m := e.mustMCP(t, "reader-secret", "list_review_items", map[string]any{"network_id": "net-p", "sort": "newest"}); m["items"] == nil {
		t.Fatalf("sort alias: %v", m)
	}
	if _, errObj := e.mcpResult(t, "reader-secret", "list_review_items", map[string]any{"network_id": "net-p", "sort": "newest", "order": "risk"}); errObj == nil || errObj["code"] != float64(-32602) {
		t.Fatalf("conflicting sort/order: %v", errObj)
	}

	// summarize_reviews explains SID attribution and counts unattributed IDS reviews.
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	for i, ev := range []string{`{"source":"suricata","signature":"ET POLICY x","sid":2100009}`, `{"source":"suricata","signature":"no sid here"}`} {
		if _, _, err := st.UpsertActiveReview(ctx, store.ReviewItemRecord{NetworkID: "net-p", HostID: "ws-1", TargetType: "raw_ip", Target: fmt.Sprintf("203.0.113.%d", 120+i),
			L4Proto: "tcp", DstPort: 443, TriggerReasons: []string{"ids_alert"}, RiskScore: 70, EvidenceDigest: fmt.Sprintf("sid%d", i), EvidenceJSON: ev, CreatedAt: at, UpdatedAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	s := e.mustMCP(t, "reader-secret", "summarize_reviews", map[string]any{"network_id": "net-p"})
	if note, _ := s["sid_attribution_note"].(string); !strings.Contains(note, "winning") || s["unattributed_ids_reviews"] != float64(1) || s["ids_review_count"] != float64(2) {
		t.Fatalf("SID attribution: note=%v unattributed=%v ids=%v", s["sid_attribution_note"], s["unattributed_ids_reviews"], s["ids_review_count"])
	}
}
