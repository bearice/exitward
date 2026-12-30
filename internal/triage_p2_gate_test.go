package integration_test

// Issue #28 triage P2 gate (SQLite + PostgreSQL via EXITWARD_TEST_PG_DSN):
//
//   - flow_exemptions dst_cidrs: validated / canonicalized on REST and MCP,
//     listed back, and an exemption narrowed by dst_cidrs only silences flows
//     whose dst_ip falls inside a prefix (ports and proto still enforced).
//   - Beacon dismissal cooldown: after an operator dismisses a
//     beacon_suspected review, samples at or before resolved_at (periodic or
//     long-tunnel) never re-raise it; a re-raise needs min_samples fresh
//     periodic intervals after the dismissal.
//   - review_items.last_occurrence_at: set on creation, advanced only by real
//     sightings (never backwards), untouched by enrichment evidence/reason
//     refreshes; returned by REST and MCP list/detail.
//   - get_review_detail resolved_domains: network-wide reverse DNS for raw_ip
//     reviews (other hosts' lookups, newest first, bounded window).
//   - Migration 0012 -> 0013 (PostgreSQL).

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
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
)

// newTriageP2Env is newDynEnv with a 3-sample beacon detector.
func newTriageP2Env(t *testing.T, st store.Store) *dynEnv {
	t.Helper()
	cfg := dynConfig()
	cfg.Triage.Beacon.MinSamples = 3
	auth, err := authz.NewFromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cor := correlator.New(st, cfg)
	if err := cor.SeedStaticInventory(context.Background()); err != nil {
		t.Fatal(err)
	}
	signer, err := policy.GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	svc := policy.NewService(st, signer, cfg.Policy)
	svc.SetTriageDefaults(cfg.Triage)
	e := &dynEnv{st: st, cfg: cfg, auth: auth, cor: cor, svc: svc, now: time.Now().UTC().Truncate(time.Second)}
	now := time.Now().UTC()
	e.clock.Store(&now)
	svc.SetClock(func() time.Time { return *e.clock.Load() })
	mcpSrv := mcp.NewServer(st, auth, cfg.TrustedOrigins).WithPolicy(svc)
	e.srv = httptest.NewServer(api.NewServer(cfg, st, auth, cor, mcpSrv).WithPolicy(svc).Handler())
	t.Cleanup(e.srv.Close)
	e.hc = supHTTP{t: t, url: e.srv.URL}
	return e
}

func p2Flow(id, src, dst, proto string, srcPort, dstPort int, start time.Time, durSec int) protocol.TelemetryEvent {
	end := start.Add(time.Duration(durSec) * time.Second)
	return protocol.TelemetryEvent{Kind: protocol.EventKindFlowSummary, EventID: id, SensorInstanceID: "s1", SensorRunID: "r1", SensorFlowID: id, ObservedAt: end,
		Flow: &protocol.FlowSummary{SrcIP: src, SrcPort: srcPort, DstIP: dst, DstPort: dstPort, L4Proto: proto, BytesOut: 1200, BytesIn: 900, DurationSec: durSec,
			StartedAt: start, EndedAt: end, State: "closed"}}
}

func TestTriageP2Gate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) {
			// One env per store: the ingest batch sequence is per agent.
			e := newTriageP2Env(t, st)
			t.Run("dst_cidrs", func(t *testing.T) { runP2DstCIDRs(t, e) })
			t.Run("beacon_cooldown", func(t *testing.T) { runP2BeaconCooldown(t, e) })
			t.Run("last_occurrence_at", func(t *testing.T) { runP2LastOccurrence(t, e) })
			t.Run("resolved_domains", func(t *testing.T) { runP2ResolvedDomains(t, e) })
		})
	}
}

// ---------------------------------------------------------------- dst_cidrs

func runP2DstCIDRs(t *testing.T, e *dynEnv) {
	body := func(extra map[string]any) map[string]any {
		b := map[string]any{"network_id": "net-p", "scope_type": "host", "scope_id": "ws-1", "proto": "tcp",
			"dst_ports": []int{8443}, "dst_cidrs": []string{"198.51.100.71/31"}, "reason": "own CDN front"}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}
	for i, bad := range []map[string]any{
		body(map[string]any{"dst_cidrs": []string{"198.51.100.300/32"}}),
		body(map[string]any{"dst_cidrs": []string{"198.51.100.7"}}),
		body(map[string]any{"dst_cidrs": []string{"0.0.0.0/0"}}),
		body(map[string]any{"dst_cidrs": []string{"::/0"}}),
		body(map[string]any{"dst_cidrs": []string{"::ffff:198.51.100.7/128"}}),
		body(map[string]any{"dst_ports": []int{}}), // dst_cidrs never replaces the port narrowing
	} {
		if code, _, out := e.hc.do("POST", "admin-secret", "/api/v1/exemptions", "", bad); code != http.StatusBadRequest {
			t.Fatalf("bad dst_cidrs exemption %d: want 400, got %d %v", i, code, out)
		}
	}
	code, _, created := e.hc.do("POST", "admin-secret", "/api/v1/exemptions", "", body(nil))
	if code != http.StatusCreated {
		t.Fatalf("create dst_cidrs exemption: %d %v", code, created)
	}
	fe, _ := created["flow_exemption"].(map[string]any)
	if got, _ := json.Marshal(fe["dst_cidrs"]); string(got) != `["198.51.100.70/31"]` {
		t.Fatalf("canonical dst_cidrs: %s (%v)", got, fe)
	}
	if s, _ := created["summary"].(string); !strings.Contains(s, "dst_cidrs=[198.51.100.70/31]") {
		t.Fatalf("summary lacks dst_cidrs: %q", s)
	}

	// Inside the prefix: exempt (skip_baseline default -> no review).
	at := e.now.Add(-time.Hour)
	e.send(t, p2Flow("dc-in", "192.0.2.21", "198.51.100.71", "tcp", 40000, 8443, at, 5))
	if n := len(e.reviewsFor(t, "ws-1", "198.51.100.71")); n != 0 {
		t.Fatalf("dst_cidrs-exempt flow raised %d reviews", n)
	}
	// Outside the prefix, same host/proto/port: still reviewed.
	e.send(t, p2Flow("dc-out", "192.0.2.21", "198.51.100.72", "tcp", 40001, 8443, at, 5))
	if n := len(e.reviewsFor(t, "ws-1", "198.51.100.72")); n != 1 {
		t.Fatalf("flow outside dst_cidrs: %d reviews, want 1", n)
	}
	// Inside the prefix but another port: still reviewed.
	e.send(t, p2Flow("dc-port", "192.0.2.21", "198.51.100.70", "tcp", 40002, 9443, at, 5))
	if n := len(e.reviewsFor(t, "ws-1", "198.51.100.70")); n != 1 {
		t.Fatalf("flow on another port: %d reviews, want 1", n)
	}

	// REST list returns dst_cidrs.
	code, _, list := e.hc.do("GET", "reader-secret", "/api/v1/exemptions?network_id=net-p", "", nil)
	if code != http.StatusOK || !strings.Contains(string(mustJSON(t, list)), `"dst_cidrs":["198.51.100.70/31"]`) {
		t.Fatalf("list exemptions: %d %v", code, list)
	}

	// MCP create_flow_exemption accepts and canonicalizes dst_cidrs.
	tools := callMCPRaw(t, e.srv.URL+"/mcp", "admin-secret", "tools/list", map[string]any{})
	if !strings.Contains(string(mustJSON(t, tools)), `"dst_cidrs"`) {
		t.Fatal("MCP create_flow_exemption schema lacks dst_cidrs")
	}
	res, errObj := e.mcpCall(t, "admin-secret", "create_flow_exemption", map[string]any{"network_id": "net-p", "scope_type": "host", "scope_id": "ws-2",
		"proto": "tcp", "dst_ports": []int{443}, "dst_cidrs": []string{"2001:db8:77::1/48", "203.0.113.5/32"}, "reason": "mcp"})
	if errObj != nil {
		t.Fatalf("mcp create_flow_exemption: %v", errObj)
	}
	mfe, _ := res["flow_exemption"].(map[string]any)
	if got, _ := json.Marshal(mfe["dst_cidrs"]); string(got) != `["203.0.113.5/32","2001:db8:77::/48"]` {
		t.Fatalf("mcp dst_cidrs: %s (%v)", got, res)
	}
	if _, errObj := e.mcpCall(t, "admin-secret", "create_flow_exemption", map[string]any{"network_id": "net-p", "scope_type": "host", "scope_id": "ws-2",
		"proto": "tcp", "dst_ports": []int{443}, "dst_cidrs": []string{"nope"}, "reason": "mcp"}); errObj == nil {
		t.Fatal("mcp accepted malformed dst_cidrs")
	}
}

// ---------------------------------------------------------------- beacon cooldown

func activeBeacon(t *testing.T, e *dynEnv, target string) bool {
	t.Helper()
	for _, it := range e.reviewsFor(t, "ws-1", target) {
		if store.IsActiveReviewStatus(it.Status) && slices.Contains(it.TriggerReasons, "beacon_suspected") {
			return true
		}
	}
	return false
}

func dismissBeacon(t *testing.T, e *dynEnv, target string, at time.Time) time.Time {
	t.Helper()
	var rv *store.ReviewItemRecord
	for _, it := range e.reviewsFor(t, "ws-1", target) {
		if store.IsActiveReviewStatus(it.Status) && slices.Contains(it.TriggerReasons, "beacon_suspected") {
			rv = &it
		}
	}
	if rv == nil {
		t.Fatalf("no active beacon review for %s", target)
	}
	e.clock.Store(&at)
	code, _, out := e.hc.do("POST", "admin-secret", "/api/v1/reviews/"+rv.ID+"/resolve", "", map[string]any{"action": "dismiss",
		"expected_version": rv.Version, "expected_evidence_digest": rv.EvidenceDigest, "reason": "known benign poller"})
	if code != http.StatusOK {
		t.Fatalf("dismiss %s: %d %v", rv.ID, code, out)
	}
	d, err := e.st.GetReviewDetail(context.Background(), []string{"net-p"}, rv.ID)
	if err != nil || d.Item.Status != "suppressed" || d.Item.Resolution != "dismiss" || d.Item.ResolvedAt == nil {
		t.Fatalf("dismissed review: %+v err=%v", d, err)
	}
	return *d.Item.ResolvedAt
}

func runP2BeaconCooldown(t *testing.T, e *dynEnv) {
	base := e.now.Add(-3 * time.Hour)
	const dst = "198.51.100.60"
	fl := func(id string, start time.Time) {
		e.send(t, p2Flow(id, "192.0.2.21", dst, "tcp", 40000, 8443, start, 5))
	}

	// Regular 60s periodicity crosses the threshold after 3 intervals.
	for i := 0; i < 4; i++ {
		fl("pb-"+string(rune('a'+i)), base.Add(time.Duration(i)*time.Minute))
	}
	if !activeBeacon(t, e, dst) {
		t.Fatal("periodic flows did not raise beacon_suspected")
	}
	resolvedAt := dismissBeacon(t, e, dst, base.Add(200*time.Second))

	// A late historical sample (started before the dismissal) never re-raises.
	fl("pb-hist", base.Add(190*time.Second))
	if activeBeacon(t, e, dst) {
		t.Fatal("historical sample re-raised a dismissed beacon")
	}
	// Fresh periodic samples after the dismissal: the accumulator restarts
	// with the first one, so the beacon re-raises only after min_samples (3)
	// fresh intervals, never from the pre-dismissal window.
	post := resolvedAt.Add(time.Minute)
	for i := 0; i < 3; i++ {
		fl("pb-post-"+string(rune('a'+i)), post.Add(time.Duration(i)*time.Minute))
		if activeBeacon(t, e, dst) {
			t.Fatalf("beacon re-raised after only %d post-dismissal flows", i+1)
		}
	}
	fl("pb-post-d", post.Add(3*time.Minute))
	if !activeBeacon(t, e, dst) {
		t.Fatal("fresh post-dismissal periodicity did not re-raise beacon_suspected")
	}

	// Long-tunnel: a tunnel that started before the dismissal is the same
	// historical evidence; one that starts after it re-raises.
	const tun = "198.51.100.61"
	e.send(t, p2Flow("lt-1", "192.0.2.21", tun, "tcp", 41000, 8443, base, 4000))
	if !activeBeacon(t, e, tun) {
		t.Fatal("long tunnel did not raise beacon_suspected")
	}
	cut := dismissBeacon(t, e, tun, base.Add(5000*time.Second))
	e.send(t, p2Flow("lt-2", "192.0.2.21", tun, "tcp", 41001, 8443, base.Add(100*time.Second), 4000))
	if activeBeacon(t, e, tun) {
		t.Fatal("pre-dismissal long tunnel re-raised beacon_suspected")
	}
	e.send(t, p2Flow("lt-3", "192.0.2.21", tun, "tcp", 41002, 8443, cut.Add(time.Second), 4000))
	if !activeBeacon(t, e, tun) {
		t.Fatal("post-dismissal long tunnel did not re-raise beacon_suspected")
	}
}

// ---------------------------------------------------------------- last_occurrence_at

func runP2LastOccurrence(t *testing.T, e *dynEnv) {
	ctx := context.Background()
	const dst = "198.51.100.80"
	base := e.now.Add(-2 * time.Hour)
	t1, t2 := base.Add(10*time.Second), base.Add(10*time.Minute)
	get := func() store.ReviewItemRecord {
		t.Helper()
		items := e.reviewsFor(t, "ws-1", dst)
		if len(items) != 1 {
			t.Fatalf("reviews for %s: %d", dst, len(items))
		}
		return items[0]
	}
	e.send(t, p2Flow("lo-1", "192.0.2.21", dst, "udp", 40000, 30400, t1, 5))
	rv := get()
	if rv.OccurrenceCount != 1 || rv.LastOccurrenceAt == nil || !rv.LastOccurrenceAt.Equal(t1) {
		t.Fatalf("created review: occ=%d last=%v want %v", rv.OccurrenceCount, rv.LastOccurrenceAt, t1)
	}
	e.send(t, p2Flow("lo-2", "192.0.2.21", dst, "udp", 40001, 30400, t2, 5))
	// Out-of-order older sighting counts but never moves it backwards.
	e.send(t, p2Flow("lo-0", "192.0.2.21", dst, "udp", 40002, 30400, base, 5))
	rv = get()
	if rv.OccurrenceCount != 3 || !rv.LastOccurrenceAt.Equal(t2) {
		t.Fatalf("after sightings: occ=%d last=%v want %v", rv.OccurrenceCount, rv.LastOccurrenceAt, t2)
	}

	// Enrichment refreshes move updated_at / version, never
	// last_occurrence_at or occurrence_count.
	t3 := e.now.Add(-time.Minute)
	ev := `{"enrichment":{"org":"Example CDN"}}`
	if ok, err := e.st.UpdateReviewEvidence(ctx, "net-p", rv.ID, rv.EvidenceDigest, ev, store.SHA256Hex([]byte(ev)), t3); err != nil || !ok {
		t.Fatalf("UpdateReviewEvidence: %v %v", ok, err)
	}
	rv2 := get()
	ev2 := `{"enrichment":{"org":"Example CDN","asn":64500}}`
	if ok, err := e.st.UpdateReviewReasonsEvidence(ctx, "net-p", rv2.ID, rv2.Version, rv2.EvidenceDigest, append(rv2.TriggerReasons, "ti_match"), 90,
		ev2, store.SHA256Hex([]byte(ev2)), t3.Add(time.Second)); err != nil || !ok {
		t.Fatalf("UpdateReviewReasonsEvidence: %v %v", ok, err)
	}
	rv3 := get()
	if rv3.Version <= rv.Version || !rv3.UpdatedAt.After(t2) || rv3.OccurrenceCount != 3 || !rv3.LastOccurrenceAt.Equal(t2) {
		t.Fatalf("after enrichment: ver=%d updated=%v occ=%d last=%v", rv3.Version, rv3.UpdatedAt, rv3.OccurrenceCount, rv3.LastOccurrenceAt)
	}

	// REST list + detail and MCP list + detail all return it.
	want := t2.UTC().Format(time.RFC3339)
	same := func(v any) bool {
		s, _ := v.(string)
		ts, err := time.Parse(time.RFC3339Nano, s)
		return err == nil && ts.UTC().Format(time.RFC3339) == want
	}
	code, _, list := e.hc.do("GET", "reader-secret", "/api/v1/reviews?network_id=net-p&target="+dst, "", nil)
	items, _ := list["items"].([]any)
	if code != http.StatusOK || len(items) != 1 || !same(items[0].(map[string]any)["last_occurrence_at"]) {
		t.Fatalf("REST list last_occurrence_at: %d %v", code, list)
	}
	code, _, det := e.hc.do("GET", "reader-secret", "/api/v1/reviews/"+rv.ID, "", nil)
	if item, _ := det["item"].(map[string]any); code != http.StatusOK || !same(item["last_occurrence_at"]) {
		t.Fatalf("REST detail last_occurrence_at: %d %v", code, det)
	}
	ml, errObj := e.mcpCall(t, "reader-secret", "list_review_items", map[string]any{"network_id": "net-p", "target": dst})
	mitems, _ := ml["items"].([]any)
	if errObj != nil || len(mitems) != 1 || !same(mitems[0].(map[string]any)["last_occurrence_at"]) {
		t.Fatalf("MCP list last_occurrence_at: %v %v", errObj, ml)
	}
	md, errObj := e.mcpCall(t, "reader-secret", "get_review_detail", map[string]any{"review_item_id": rv.ID})
	if item, _ := md["item"].(map[string]any); errObj != nil || !same(item["last_occurrence_at"]) {
		t.Fatalf("MCP detail last_occurrence_at: %v %v", errObj, md)
	}
}

// ---------------------------------------------------------------- resolved_domains

func runP2ResolvedDomains(t *testing.T, e *dynEnv) {
	ctx := context.Background()
	const dst = "198.51.100.90"
	dns := func(id, client, qname, answer string, at time.Time) protocol.TelemetryEvent {
		return protocol.TelemetryEvent{Kind: protocol.EventKindDNSObservation, EventID: id, SensorInstanceID: "s1", SensorRunID: "r1", ObservedAt: at,
			DNS: &protocol.DNSObservation{ClientIP: client, ResolverIP: "198.51.100.53", QName: qname, RRType: "A", RCode: "NOERROR",
				Answers: []protocol.DNSRR{{Owner: qname, RRType: "A", RData: answer, TTLSec: 300}}}}
	}
	// Another host (ws-2) resolved two names to the IP; ws-1 never did, so
	// its flow stays a raw_ip review (the shared CDN case).
	e.send(t,
		dns("rd-1", "192.0.2.23", "svc-a.example.com", dst, e.now.Add(-20*time.Minute)),
		dns("rd-2", "192.0.2.23", "svc-b.example.com", dst, e.now.Add(-10*time.Minute)),
		dns("rd-3", "192.0.2.23", "other.example.com", "198.51.100.91", e.now.Add(-5*time.Minute)),
	)
	// Outside the window and in another network: never listed.
	for _, rec := range []store.DNSObservationRecord{
		{NetworkID: "net-p", HostID: "ws-2", QName: "stale.example.com", ObservedAt: e.now.Add(-8 * 24 * time.Hour)},
		{NetworkID: "net-q", HostID: "q-1", QName: "foreign.example.com", ObservedAt: e.now.Add(-time.Minute)},
	} {
		rec.AgentID, rec.ClientIP, rec.SensorSource, rec.RRType, rec.RCode, rec.ResolvedIP, rec.CNAMEJSON = "gw-p", "192.0.2.23", "dnstap", "A", "NOERROR", dst, "[]"
		rec.ExpiresAt = rec.ObservedAt.Add(5 * time.Minute)
		if err := e.st.InsertDNSObservation(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}
	e.send(t, p2Flow("rd-flow", "192.0.2.21", dst, "udp", 40000, 30400, e.now.Add(-time.Minute), 5))
	items := e.reviewsFor(t, "ws-1", dst)
	if len(items) != 1 || items[0].TargetType != "raw_ip" {
		t.Fatalf("raw_ip review for %s: %+v", dst, items)
	}
	want := `["svc-b.example.com","svc-a.example.com"]`
	code, _, det := e.hc.do("GET", "reader-secret", "/api/v1/reviews/"+items[0].ID, "", nil)
	if got, _ := json.Marshal(det["resolved_domains"]); code != http.StatusOK || string(got) != want {
		t.Fatalf("REST resolved_domains: %d %s", code, got)
	}
	md, errObj := e.mcpCall(t, "reader-secret", "get_review_detail", map[string]any{"review_item_id": items[0].ID})
	if got, _ := json.Marshal(md["resolved_domains"]); errObj != nil || string(got) != want {
		t.Fatalf("MCP resolved_domains: %v %s", errObj, got)
	}

	// A raw_ip review with no reverse DNS omits the field.
	e.send(t, p2Flow("rd-flow-2", "192.0.2.21", "198.51.100.99", "udp", 40001, 30400, e.now.Add(-time.Minute), 5))
	other := e.reviewsFor(t, "ws-1", "198.51.100.99")
	if len(other) != 1 {
		t.Fatalf("review for 198.51.100.99: %d", len(other))
	}
	if _, _, det := e.hc.do("GET", "reader-secret", "/api/v1/reviews/"+other[0].ID, "", nil); det["resolved_domains"] != nil {
		t.Fatalf("unexpected resolved_domains: %v", det["resolved_domains"])
	}
}

// ---------------------------------------------------------------- migration 0012 -> 0013 (PostgreSQL)

func pgSchemaBefore(t *testing.T, pgDSN, upTo string) (string, *pgx.Conn) {
	t.Helper()
	ctx := context.Background()
	schema := "exitward_m13_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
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
		if name >= upTo {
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

// TestTriageP2MigrationPostgres upgrades a populated PostgreSQL schema from
// 0012 to 0013_triage_p2_dst_cidrs_and_last_occ: existing exemptions read
// back with no dst_cidrs, last_occurrence_at is backfilled from updated_at
// (other review columns unchanged), the reverse-DNS index exists, the new
// columns round-trip through the store API, and the upgrade is idempotent.
func TestTriageP2MigrationPostgres(t *testing.T) {
	pgDSN := os.Getenv("EXITWARD_TEST_PG_DSN")
	if pgDSN == "" {
		t.Skip("EXITWARD_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	scoped, conn := pgSchemaBefore(t, pgDSN, "0013")
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	upd := time.Date(2026, 12, 2, 3, 4, 5, 0, time.UTC)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO flow_exemptions (id, network_id, scope_type, scope_id, proto, dst_ports_json, reason, created_by, created_at)
			VALUES ('ex-1', 'net-a', 'host', 'ws-1', 'tcp', '[8443]', 'seed', 'test', $1)`, []any{at}},
		{`INSERT INTO review_items (id, network_id, host_id, target_type, target, l4_proto, dst_port, trigger_reasons_json, status, risk_score, version, evidence_digest, evidence_json, occurrence_count, created_at, updated_at)
			VALUES ('rv-1', 'net-a', 'ws-1', 'raw_ip', '203.0.113.9', 'tcp', 8443, '["raw_ip"]', 'needs_human', 60, 3, 'd1', '{}', 4, $1, $2)`, []any{at, upd}},
	} {
		if _, err := conn.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	if _, err := conn.Exec(ctx, `SELECT dst_cidrs_json FROM flow_exemptions`); err == nil {
		t.Fatal("dst_cidrs_json exists before 0013")
	}
	st, err := factory.Open(ctx, config.DatabaseConfig{Driver: "postgres", DSN: scoped, MaxOpenConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate 0012 -> 0013: %v", err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	var cidrs string
	if err := conn.QueryRow(ctx, `SELECT dst_cidrs_json FROM flow_exemptions WHERE id = 'ex-1'`).Scan(&cidrs); err != nil || cidrs != "[]" {
		t.Fatalf("dst_cidrs_json default: %q %v", cidrs, err)
	}
	var lastOcc, updatedAt time.Time
	var ver, occ int64
	if err := conn.QueryRow(ctx, `SELECT last_occurrence_at, updated_at, version, occurrence_count FROM review_items WHERE id = 'rv-1'`).Scan(&lastOcc, &updatedAt, &ver, &occ); err != nil ||
		!lastOcc.Equal(upd) || !updatedAt.Equal(upd) || ver != 3 || occ != 4 {
		t.Fatalf("review after 0013: last=%v updated=%v ver=%d occ=%d err=%v", lastOcc, updatedAt, ver, occ, err)
	}
	var idx int
	if err := conn.QueryRow(ctx, `SELECT COUNT(*) FROM pg_indexes WHERE schemaname = current_schema() AND tablename = 'dns_observations'
		AND indexname = 'idx_dns_net_resolved_ip_observed'`).Scan(&idx); err != nil || idx != 1 {
		t.Fatalf("reverse DNS index: %d %v", idx, err)
	}
	var n int
	if err := conn.QueryRow(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = '0013_triage_p2_dst_cidrs_and_last_occ.sql'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("0013 not recorded: %d %v", n, err)
	}

	exs, err := st.ListActiveFlowExemptions(ctx, "net-a", time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC))
	if err != nil || len(exs) != 1 || exs[0].DstCIDRs != nil {
		t.Fatalf("exemption after 0013: %+v err=%v", exs, err)
	}
	d, err := st.GetReviewDetail(ctx, []string{"net-a"}, "rv-1")
	if err != nil || d.Item.LastOccurrenceAt == nil || !d.Item.LastOccurrenceAt.Equal(upd) {
		t.Fatalf("review detail after 0013: %+v err=%v", d, err)
	}
	next := upd.Add(time.Hour)
	created, item, err := st.UpsertActiveReview(ctx, store.ReviewItemRecord{NetworkID: "net-a", HostID: "ws-1", TargetType: "raw_ip", Target: "203.0.113.9",
		L4Proto: "tcp", DstPort: 8443, TriggerReasons: []string{"raw_ip"}, RiskScore: 10, CreatedAt: next, UpdatedAt: next})
	if err != nil || created || item.OccurrenceCount != 5 || item.LastOccurrenceAt == nil || !item.LastOccurrenceAt.Equal(next) {
		t.Fatalf("upsert after 0013: created=%v %+v err=%v", created, item, err)
	}
}
