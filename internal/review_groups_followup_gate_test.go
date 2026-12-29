package integration_test

// Issue #14 review follow-up gate (SQLite + PostgreSQL via
// EXITWARD_TEST_PG_DSN): group drill-downs intersect (never replace) the
// query's own trigger_reason / domain filters; an explicit blank l4_proto is
// distinct from "any protocol" end to end (ingested via ProcessBatch); MCP
// group_reviews never returns a non-advancing page (bounded display strings,
// -32602 when one group cannot fit); strict REST/MCP validation (bad
// integers, unknown/null arguments, limit 0, status=all parity); the
// "(other)" domain bucket drills down; and list_review_items has_more is
// exact (no cursor to an empty page).

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

func TestReviewGroupsFollowupGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runReviewGroupsFollowupGate(t, st) })
	}
}

func idsOf(t *testing.T, list map[string]any) []string {
	t.Helper()
	items, _ := list["items"].([]any)
	out := []string{}
	for _, it := range items {
		out = append(out, it.(map[string]any)["id"].(string))
	}
	sort.Strings(out)
	return out
}

func groupByKey(t *testing.T, res map[string]any, key string) map[string]any {
	t.Helper()
	for _, raw := range res["groups"].([]any) {
		if g := raw.(map[string]any); g["key"] == key {
			return g
		}
	}
	t.Fatalf("group %q not found in %v", key, res["groups"])
	return nil
}

func runReviewGroupsFollowupGate(t *testing.T, st store.Store) {
	ctx := context.Background()
	e := newRGEnv(t, st)
	now := time.Now().UTC().Truncate(time.Second)
	seq := int64(0)
	ingest := func(evs ...protocol.TelemetryEvent) {
		t.Helper()
		seq++
		hash, err := protocol.ComputeEventsHash(evs)
		if err != nil {
			t.Fatal(err)
		}
		agent := &authz.AgentPrincipal{AgentID: "gw-p", NetworkID: "net-p", Name: "GW P", Role: "ingest_only"}
		if _, err := e.cor.ProcessBatch(ctx, agent, &protocol.IngestBatch{SchemaVersion: protocol.SchemaVersionV1, BootEpoch: "ep-rg",
			BatchSeq: seq, PayloadSHA256: hash, SentAt: now, Events: evs}); err != nil {
			t.Fatal(err)
		}
	}
	signal := func(id, src, indicator, proto string, port int) protocol.TelemetryEvent {
		return protocol.TelemetryEvent{Kind: protocol.EventKindExternalSignal, EventID: id, SensorInstanceID: "generic", SensorRunID: "run", ObservedAt: now,
			Signal: &protocol.ExternalSignal{Source: "generic", SignalType: "ids_alert", SrcIP: src, Indicator: indicator, L4Proto: proto, DstPort: port,
				SignatureOrScenario: "follow-up probe", Severity: "high"}}
	}
	seed := func(host, ttype, target string, port int, reasons ...string) string {
		t.Helper()
		_, it, err := st.UpsertActiveReview(ctx, store.ReviewItemRecord{NetworkID: "net-p", HostID: host, TargetType: ttype, Target: target,
			L4Proto: "tcp", DstPort: port, TriggerReasons: reasons, Status: "needs_human", RiskScore: 50,
			EvidenceDigest: "d-" + target, EvidenceJSON: `{}`, CreatedAt: now, UpdatedAt: now})
		if err != nil {
			t.Fatal(err)
		}
		return it.ID
	}
	list := func(qs string) []string {
		t.Helper()
		code, out := e.get("reader-secret", "/api/v1/reviews?limit=200&"+qs)
		if code != 200 {
			t.Fatalf("GET /reviews?%s: %d %v", qs, code, out)
		}
		return idsOf(t, out)
	}
	mcpList := func(args map[string]any) []string {
		t.Helper()
		args["limit"] = 200
		m, errObj := e.mcp("reader-secret", "list_review_items", args)
		if errObj != nil {
			t.Fatalf("list_review_items %v: %v", args, errObj)
		}
		return idsOf(t, m)
	}
	groups := func(qs string) map[string]any {
		t.Helper()
		code, out := e.get("reader-secret", "/api/v1/reviews/groups?limit=200&"+qs)
		if code != 200 {
			t.Fatalf("GET /groups?%s: %d %v", qs, code, out)
		}
		return out
	}

	// ------------------------------------------------------------ P1: intersection, never replacement
	a := seed("ws-2", "domain", "a.example.com", 443, "first_seen", "ids_alert")
	b := seed("ws-2", "domain", "b.example.com", 443, "ids_alert")
	want := []string{a}
	res := groups("group_by=trigger_reason&host_id=ws-2&trigger_reason=first_seen")
	g := groupByKey(t, res, "reason:ids_alert")
	f := g["filter"].(map[string]any)
	if g["review_count"] != float64(1) || fmt.Sprint(f["trigger_reasons"]) != "[first_seen ids_alert]" {
		t.Fatalf("reason group under first_seen: %v", g)
	}
	dq := filterQuery(f)
	dq.Set("host_id", "ws-2")
	if got := list(dq.Encode()); !slices.Equal(got, want) {
		t.Fatalf("trigger_reason drill-down: got %v want %v (B=%s)", got, want, b)
	}
	if got := mcpList(mcpListArgs(dq)); !slices.Equal(got, want) {
		t.Fatalf("MCP trigger_reason drill-down: got %v want %v", got, want)
	}
	if got := list("host_id=ws-2&trigger_reason=first_seen,ids_alert"); !slices.Equal(got, want) {
		t.Fatalf("comma-separated trigger_reason: %v", got)
	}
	if got := list("host_id=ws-2&trigger_reason=ids_alert"); len(got) != 2 {
		t.Fatalf("single trigger_reason: %v", got)
	}
	mg, errObj := e.mcp("reader-secret", "group_reviews", map[string]any{"group_by": "trigger_reason", "host_id": "ws-2", "trigger_reason": "first_seen"})
	if errObj != nil || fmt.Sprint(groupByKey(t, mg, "reason:ids_alert")["filter"].(map[string]any)["trigger_reasons"]) != "[first_seen ids_alert]" {
		t.Fatalf("MCP group under first_seen: %v %v", errObj, mg)
	}
	res = groups("group_by=domain&host_id=ws-2&domain=a.example.com")
	g = groupByKey(t, res, "domain:example.com")
	f = g["filter"].(map[string]any)
	if g["review_count"] != float64(1) || fmt.Sprint(f["domains"]) != "[a.example.com example.com]" {
		t.Fatalf("domain group under a.example.com: %v", g)
	}
	dq = filterQuery(f)
	dq.Set("host_id", "ws-2")
	if got := list(dq.Encode()); !slices.Equal(got, want) {
		t.Fatalf("domain drill-down: got %v want %v", got, want)
	}
	if got := mcpList(mcpListArgs(dq)); !slices.Equal(got, want) {
		t.Fatalf("MCP domain drill-down: got %v want %v", got, want)
	}

	// ------------------------------------------------------------ P1: blank protocol is not a wildcard (ProcessBatch)
	ingest(signal("blank0", "192.0.2.21", "blank0.example.com", "", 0), signal("udp0", "192.0.2.21", "udp0.example.com", "udp", 0))
	all0 := list("host_id=ws-1&dst_port=0")
	if len(all0) != 2 {
		t.Fatalf("ingested port-0 reviews: %v", all0)
	}
	blank := list("host_id=ws-1&dst_port=0&l4_proto=")
	if len(blank) != 1 {
		t.Fatalf("explicit blank l4_proto: %v", blank)
	}
	if got := list("host_id=ws-1&dst_port=0&l4_proto=none"); !slices.Equal(got, blank) {
		t.Fatalf("l4_proto=none: %v", got)
	}
	if got := list("host_id=ws-1&dst_port=0&l4_proto=udp"); len(got) != 1 || got[0] == blank[0] {
		t.Fatalf("udp/0: %v", got)
	}
	for _, dim := range []string{"port", "host_port"} {
		res = groups("group_by=" + dim + "&host_id=ws-1&dst_port=0")
		if res["total_groups"] != float64(2) {
			t.Fatalf("%s groups: %v", dim, res)
		}
		for _, raw := range res["groups"].([]any) {
			g := raw.(map[string]any)
			f := g["filter"].(map[string]any)
			proto, has := f["l4_proto"]
			if !has {
				t.Fatalf("%s group %v: filter lacks l4_proto", dim, g)
			}
			dq := filterQuery(f)
			dq.Set("host_id", "ws-1")
			got := list(dq.Encode())
			if len(got) != 1 || (proto == "") != (got[0] == blank[0]) {
				t.Fatalf("%s group %v drill-down: %v (blank=%v)", dim, g["key"], got, blank)
			}
			if mgot := mcpList(mcpListArgs(dq)); !slices.Equal(mgot, got) {
				t.Fatalf("%s group %v MCP drill-down: %v", dim, g["key"], mgot)
			}
			if proto == "" && !strings.Contains(g["label"].(string), "(none)/0") {
				t.Fatalf("blank protocol label: %v", g["label"])
			}
		}
	}
	if got := mcpList(map[string]any{"host_id": "ws-1", "dst_port": 0, "l4_proto": ""}); !slices.Equal(got, blank) {
		t.Fatalf("MCP explicit blank l4_proto: %v", got)
	}
	if got := mcpList(map[string]any{"host_id": "ws-1", "dst_port": 0}); len(got) != 2 {
		t.Fatalf("MCP omitted l4_proto: %v", got)
	}
	mg, errObj = e.mcp("reader-secret", "group_reviews", map[string]any{"group_by": "port", "host_id": "ws-1", "dst_port": 0, "l4_proto": ""})
	if errObj != nil || mg["total_groups"] != float64(1) || mg["total_reviews"] != float64(1) {
		t.Fatalf("MCP group_reviews blank l4_proto: %v %v", errObj, mg)
	}

	// ------------------------------------------------------------ P2: MCP group_reviews never stalls on a huge group
	huge := strings.Repeat("z", 17000)
	ingest(signal("huge", "192.0.2.22", huge, "tcp", 333))
	for off := 0; off < 3; off++ {
		mg, errObj = e.mcp("reader-secret", "group_reviews", map[string]any{"group_by": "target", "dst_port": 333, "offset": off})
		if errObj != nil {
			t.Fatalf("group_reviews huge target: %v", errObj)
		}
		cnt := int(mg["count"].(float64))
		if off == 0 && (cnt != 1 || mg["truncated"] != false || mg["has_more"] != false || mg["next_offset"] != nil) {
			t.Fatalf("huge target page: %v", mg)
		}
		if cnt == 0 && (mg["has_more"] == true || mg["next_offset"] != nil) {
			t.Fatalf("non-advancing page at offset %d: %v", off, mg)
		}
		if cnt > 0 {
			hg := mg["groups"].([]any)[0].(map[string]any)
			if utf8.RuneCountInString(hg["label"].(string)) > 256 || utf8.RuneCountInString(hg["sample_targets"].([]any)[0].(string)) > 256 ||
				hg["filter"].(map[string]any)["target"] != huge {
				t.Fatalf("huge target display/filter bounds: label=%d filter=%d", len(hg["label"].(string)), len(hg["filter"].(map[string]any)["target"].(string)))
			}
		}
	}
	if got := mcpList(map[string]any{"target": huge, "dst_port": 333}); len(got) != 1 {
		t.Fatalf("huge target drill-down: %v", got)
	}
	seed("srv-1", "domain", strings.Repeat("y", 40000)+".example.org", 444, "first_seen")
	_, errObj = e.mcp("reader-secret", "group_reviews", map[string]any{"group_by": "target", "dst_port": 444})
	if errObj == nil || errObj["code"] != float64(-32602) || !strings.Contains(errObj["message"].(string), "response budget") {
		t.Fatalf("oversized single group: want -32602, got %v", errObj)
	}

	// ------------------------------------------------------------ P2: strict validation and status=all parity
	for _, qs := range []string{"min_risk=no", "limit=x", "offset=no", "offset=-1", "limit=0", "limit=201", "min_risk=101", "min_risk=-1"} {
		if code, out := e.get("reader-secret", "/api/v1/reviews?"+qs); code != 400 {
			t.Fatalf("GET /reviews?%s: want 400, got %d %v", qs, code, out)
		}
	}
	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		{"list_review_items", map[string]any{"hostid": "ws-1"}},
		{"list_review_items", map[string]any{"limit": 0}},
		{"list_review_items", map[string]any{"host_id": nil}},
		{"list_review_items", map[string]any{"dst_port": nil}},
		{"list_review_items", map[string]any{"l4_proto": nil}},
		{"list_review_items", map[string]any{"trigger_reasons": []string{""}}},
		{"group_reviews", map[string]any{"group_by": "host", "role": nil}},
		{"group_reviews", map[string]any{"group_by": "host", "limit": nil}},
		{"group_reviews", map[string]any{"group_by": "host", "grup": 1}},
	} {
		if _, errObj := e.mcp("reader-secret", c.tool, c.args); errObj == nil || errObj["code"] != float64(-32602) {
			t.Fatalf("%s %v: want -32602, got %v", c.tool, c.args, errObj)
		}
	}
	mAll, errObj := e.mcp("reader-secret", "list_review_items", map[string]any{"status": "all"})
	mNone, errObj2 := e.mcp("reader-secret", "list_review_items", map[string]any{})
	if errObj != nil || errObj2 != nil || mAll["total_count"] != mNone["total_count"] {
		t.Fatalf("list_review_items status=all: %v %v %v %v", errObj, errObj2, mAll["total_count"], mNone["total_count"])
	}
	if _, errObj := e.mcp("reader-secret", "group_reviews", map[string]any{"group_by": "host", "status": "all"}); errObj != nil {
		t.Fatalf("group_reviews status=all: %v", errObj)
	}

	// ------------------------------------------------------------ P2: (other) domain bucket drills down
	other := seed("cam-1", "domain", ".", 443, "first_seen")
	res = groups("group_by=domain&host_id=cam-1")
	g = groupByKey(t, res, "domain:(other)")
	if g["review_count"] != float64(1) {
		t.Fatalf("(other) group: %v", g)
	}
	dq = filterQuery(g["filter"].(map[string]any))
	dq.Set("host_id", "cam-1")
	if got := list(dq.Encode()); !slices.Equal(got, []string{other}) {
		t.Fatalf("(other) drill-down: %v", got)
	}
	if got := mcpList(mcpListArgs(dq)); !slices.Equal(got, []string{other}) {
		t.Fatalf("(other) MCP drill-down: %v", got)
	}

	// ------------------------------------------------------------ P3: exact has_more for list_review_items
	var phone []string
	for i := 0; i < 3; i++ {
		phone = append(phone, seed("phone-1", "domain", fmt.Sprintf("p%d.example.net", i), 443, "first_seen"))
	}
	m, errObj := e.mcp("reader-secret", "list_review_items", map[string]any{"host_id": "phone-1", "limit": 3})
	if errObj != nil || m["count"] != float64(3) || m["has_more"] != false || m["next_cursor"] != nil {
		t.Fatalf("terminal full page: %v %v", errObj, m)
	}
	for _, order := range []string{"risk", "newest"} {
		var walked []string
		cursor := ""
		for page := 0; ; page++ {
			args := map[string]any{"host_id": "phone-1", "limit": 2, "order": order}
			if cursor != "" {
				args["cursor"] = cursor
			}
			m, errObj := e.mcp("reader-secret", "list_review_items", args)
			if errObj != nil {
				t.Fatal(errObj)
			}
			walked = append(walked, idsOf(t, m)...)
			if m["has_more"] == false {
				if m["next_cursor"] != nil || page != 1 {
					t.Fatalf("%s: terminal page %d: %v", order, page, m)
				}
				break
			}
			if m["count"] == float64(0) || m["next_cursor"] == nil {
				t.Fatalf("%s: has_more without progress: %v", order, m)
			}
			cursor = m["next_cursor"].(string)
		}
		sort.Strings(walked)
		sort.Strings(phone)
		if !slices.Equal(walked, phone) {
			t.Fatalf("%s walk: %v want %v", order, walked, phone)
		}
	}
}
