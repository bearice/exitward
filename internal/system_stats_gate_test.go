package integration_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/api"
	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/store"
	"github.com/bearice/exitward/internal/store/factory"
)

type systemStatsBody struct {
	Server struct {
		UptimeSec      int64     `json:"uptime_sec"`
		StartedAt      time.Time `json:"started_at"`
		GoVersion      string    `json:"go_version"`
		Goroutines     int       `json:"goroutines"`
		HeapAllocBytes uint64    `json:"heap_alloc_bytes"`
		HeapInuseBytes uint64    `json:"heap_inuse_bytes"`
		SysBytes       uint64    `json:"sys_bytes"`
	} `json:"server"`
	Database  store.DatabaseStats      `json:"database"`
	Egress24h []store.EgressHourBucket `json:"egress_24h"`
}

// TestSystemStatsEndpoint: GET /api/v1/system/stats reports runtime figures,
// database size, network-scoped row counts and 24 zero-filled UTC hourly
// egress buckets aggregated in SQL (SQLite + PostgreSQL).
func TestSystemStatsEndpoint(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runSystemStatsEndpoint(t, st) })
	}
}

func runSystemStatsEndpoint(t *testing.T, st store.Store) {
	ctx := context.Background()
	cfg := &config.ServerConfig{
		Networks: []config.NetworkConfig{
			{ID: "net-a", Name: "A", LocalCIDRs: []string{"192.0.2.0/24"}},
			{ID: "net-b", Name: "B", LocalCIDRs: []string{"198.51.100.0/24"}},
		},
		APITokens: []config.APITokenConfig{
			{ID: "tok-all", Principal: "reader-all", Token: "read-all-secret", NetworkIDs: []string{"net-a", "net-b"}, Capabilities: []string{"read"}},
			{ID: "tok-a", Principal: "reader-a", Token: "read-a-secret", NetworkIDs: []string{"net-a"}, Capabilities: []string{"read"}},
			{ID: "tok-b-none", Principal: "nocap-b", Token: "nocap-b-secret", NetworkIDs: []string{"net-b"}, Capabilities: []string{"triage"}},
		},
	}
	auth, err := authz.NewFromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(api.NewServer(cfg, st, auth, nil, nil).Handler())
	defer srv.Close()

	now := time.Now().UTC()
	base := now.Truncate(time.Hour)
	for _, h := range []store.HostRecord{
		{ID: "ws-a1", NetworkID: "net-a"}, {ID: "ws-a2", NetworkID: "net-a"}, {ID: "ws-b1", NetworkID: "net-b"},
	} {
		h.DisplayName, h.Role, h.Mode, h.AgentAutonomy, h.NameSource = h.ID, "workstation", "observe", "suggest_only", "config"
		h.CreatedAt, h.UpdatedAt = now, now
		if err := st.UpsertHost(ctx, h); err != nil {
			t.Fatal(err)
		}
	}
	for i, tgt := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		if _, err := st.UpsertBaseline(ctx, store.BaselineRecord{
			NetworkID: "net-a", HostID: "ws-a1", TargetType: "domain", Target: tgt, ETLDPlusOne: "example.com",
			L4Proto: "tcp", DstPort: 443, SignalSources: "tls_sni", FirstSeen: now, LastSeen: now, HitCount: int64(i + 1),
		}); err != nil {
			t.Fatal(err)
		}
	}
	var reviews []*store.ReviewItemRecord
	for _, tgt := range []string{"a.example.com", "b.example.com"} {
		_, it, err := st.UpsertActiveReview(ctx, store.ReviewItemRecord{
			NetworkID: "net-a", HostID: "ws-a1", TargetType: "domain", Target: tgt, L4Proto: "tcp", DstPort: 443,
			TriggerReasons: []string{"first_seen"}, Status: "needs_human", RiskScore: 40,
			EvidenceDigest: "d-" + tgt, EvidenceJSON: `{}`, CreatedAt: now, UpdatedAt: now,
		})
		if err != nil {
			t.Fatal(err)
		}
		reviews = append(reviews, it)
	}
	// Resolve one: total_reviews 2, open_reviews 1.
	if err := st.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
		return tx.ResolveReview(ctx, "net-a", reviews[0].ID, reviews[0].Version, reviews[0].EvidenceDigest, "approved", "allow", "", "test", now)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.InsertExternalSignal(ctx, store.ExternalSignalRecord{
		AgentID: "gw-a", SensorInstanceID: "s", SourceEventID: "ev-1", NetworkID: "net-a", HostID: "ws-a1",
		Source: "suricata", SignalType: "alert", Severity: "medium", SignatureOrScenario: "sid:1", ObservedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	type seed struct {
		net, host string
		at        time.Time
		out, in   int64
	}
	seq := 0
	addFlow := func(s seed) {
		seq++
		if _, err := st.UpsertFlowSummary(ctx, store.FlowSummaryRecord{
			AgentID: "gw", SensorInstanceID: "s", SensorRunID: "r", SensorFlowID: fmt.Sprintf("f-%d", seq),
			NetworkID: s.net, HostID: s.host, SrcIP: "192.0.2.10", SrcPort: 40000 + seq, DstIP: "203.0.113.9",
			L4Proto: "tcp", DstPort: 443, BytesOut: s.out, BytesIn: s.in, StartedAt: s.at, EndedAt: s.at.Add(time.Second), State: "closed",
		}); err != nil {
			t.Fatal(err)
		}
	}
	addFlow(seed{"net-a", "ws-a1", base.Add(time.Minute), 100, 1000})
	addFlow(seed{"net-a", "ws-a2", base.Add(2 * time.Minute), 50, 500})
	addFlow(seed{"net-a", "ws-a1", base.Add(-3*time.Hour + 5*time.Minute), 7, 70})
	addFlow(seed{"net-a", "ws-a1", base.Add(-20*time.Hour + 59*time.Minute), 3000, 30})
	addFlow(seed{"net-a", "ws-a1", base.Add(-30 * time.Hour), 999999, 999999}) // outside the window
	addFlow(seed{"net-b", "ws-b1", base.Add(time.Minute), 1 << 20, 4})

	get := func(token, query string) (int, systemStatsBody) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/system/stats"+query, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var body systemStatsBody
		if resp.StatusCode == http.StatusOK {
			if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
		}
		return resp.StatusCode, body
	}

	// Auth: missing/unknown token 401, no read capability or foreign network 403.
	for _, c := range []struct {
		token, query string
		want         int
	}{
		{"", "", http.StatusUnauthorized},
		{"bogus", "", http.StatusUnauthorized},
		{"nocap-b-secret", "", http.StatusForbidden},
		{"read-a-secret", "?network_id=net-b", http.StatusForbidden},
	} {
		if code, _ := get(c.token, c.query); code != c.want {
			t.Fatalf("token %q query %q: status %d, want %d", c.token, c.query, code, c.want)
		}
	}

	bucket := func(b systemStatsBody, h time.Time) store.EgressHourBucket {
		t.Helper()
		for _, x := range b.Egress24h {
			if x.Hour.Equal(h) {
				return x
			}
		}
		t.Fatalf("no bucket for %s in %+v", h, b.Egress24h)
		return store.EgressHourBucket{}
	}
	checkShape := func(b systemStatsBody) {
		t.Helper()
		if len(b.Egress24h) != 24 {
			t.Fatalf("egress_24h has %d buckets, want 24", len(b.Egress24h))
		}
		for i := 1; i < 24; i++ {
			if d := b.Egress24h[i].Hour.Sub(b.Egress24h[i-1].Hour); d != time.Hour {
				t.Fatalf("bucket %d not hourly-consecutive: %s", i, d)
			}
		}
		last := b.Egress24h[23].Hour
		if last.Before(base) {
			t.Fatalf("last bucket %s precedes current hour %s", last, base)
		}
	}

	// Network-scoped to net-a (explicit network_id).
	code, a := get("read-all-secret", "?network_id=net-a")
	if code != http.StatusOK {
		t.Fatalf("stats net-a: %d", code)
	}
	checkShape(a)
	if cur := bucket(a, base); cur.BytesOut != 150 || cur.BytesIn != 1500 || cur.FlowCount != 2 {
		t.Fatalf("net-a current hour bucket: %+v", cur)
	}
	if b3 := bucket(a, base.Add(-3*time.Hour)); b3.BytesOut != 7 || b3.FlowCount != 1 {
		t.Fatalf("net-a -3h bucket: %+v", b3)
	}
	if b20 := bucket(a, base.Add(-20*time.Hour)); b20.BytesOut != 3000 || b20.BytesIn != 30 || b20.FlowCount != 1 {
		t.Fatalf("net-a -20h bucket: %+v", b20)
	}
	var totalOut, totalFlows, nonZero int64
	for _, x := range a.Egress24h {
		totalOut += x.BytesOut
		totalFlows += x.FlowCount
		if x.FlowCount > 0 {
			nonZero++
		}
	}
	if totalOut != 3157 || totalFlows != 4 || nonZero != 3 {
		t.Fatalf("net-a window totals out=%d flows=%d nonzero=%d (zero-fill/out-of-window broken)", totalOut, totalFlows, nonZero)
	}
	wantCounts := store.TableCounts{Hosts: 2, Baselines: 3, OpenReviews: 1, TotalReviews: 2, Flows: 5, ExternalSignals: 1}
	if a.Database.Counts != wantCounts {
		t.Fatalf("net-a counts %+v, want %+v", a.Database.Counts, wantCounts)
	}
	if a.Database.Driver != st.Driver() || a.Database.SizeBytes <= 0 {
		t.Fatalf("database stats: %+v", a.Database)
	}
	if a.Server.Goroutines <= 0 || a.Server.HeapAllocBytes == 0 || a.Server.HeapInuseBytes == 0 || a.Server.SysBytes == 0 ||
		a.Server.GoVersion == "" || a.Server.StartedAt.IsZero() || a.Server.UptimeSec < 0 {
		t.Fatalf("server stats: %+v", a.Server)
	}

	// A net-a-only token defaults to its own network.
	if code, own := get("read-a-secret", ""); code != http.StatusOK || own.Database.Counts != wantCounts || bucket(own, base).BytesOut != 150 {
		t.Fatalf("net-a token default scope: %d %+v", code, own.Database.Counts)
	}

	// Both networks (all allowed).
	code, all := get("read-all-secret", "")
	if code != http.StatusOK {
		t.Fatalf("stats all: %d", code)
	}
	checkShape(all)
	if cur := bucket(all, base); cur.BytesOut != 150+(1<<20) || cur.FlowCount != 3 {
		t.Fatalf("all-networks current bucket: %+v", cur)
	}
	if all.Database.Counts.Hosts != 3 || all.Database.Counts.Flows != 6 {
		t.Fatalf("all-networks counts: %+v", all.Database.Counts)
	}
}

// TestSystemStatsSQLiteFiles: SQLite size_bytes / wal_bytes come from the
// main database file and its -wal companion; an in-memory database reports 0.
func TestSystemStatsSQLiteFiles(t *testing.T) {
	ctx := context.Background()
	stores := openTestStores(t)
	disk := stores[0]
	if disk.Driver() != "sqlite" {
		t.Fatalf("first test store is %s", disk.Driver())
	}
	ds, err := disk.DatabaseStats(ctx, []string{"net-x"})
	if err != nil {
		t.Fatal(err)
	}
	if ds.SizeBytes <= 0 || ds.WALBytes < 0 {
		t.Fatalf("on-disk sqlite stats: %+v", ds)
	}

	mem, err := factory.Open(ctx, config.DatabaseConfig{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatal(err)
	}
	defer mem.Close()
	if err := mem.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	ms, err := mem.DatabaseStats(ctx, []string{"net-x"})
	if err != nil {
		t.Fatal(err)
	}
	if ms.SizeBytes != 0 || ms.WALBytes != 0 || ms.Counts != (store.TableCounts{}) {
		t.Fatalf("in-memory sqlite stats: %+v", ms)
	}
	empty, err := mem.EgressHourly(ctx, nil, time.Now().Add(-time.Hour))
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty scope egress: %v %+v", err, empty)
	}
	if got := store.FillHourlyBuckets(nil, time.Now(), 24); len(got) != 24 {
		t.Fatalf("fill: %d", len(got))
	}
}
