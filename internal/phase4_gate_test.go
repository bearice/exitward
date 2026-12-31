package integration_test

// Issue #31 Phase 4 gate (SQLite + PostgreSQL via EXITWARD_TEST_PG_DSN):
//
//   - hosts.l7_inspect ("" | "none" | "tls_sni"): validated on REST and MCP
//     set_host_mode / create_host, persisted, returned by get_host /
//     list_hosts, and audited.
//   - Changing l7_inspect is a policy change (new signed revision).
//   - The signed agent bundle carries l7_inspect only when set (omitempty):
//     the canonical encoding of unset hosts, and so every existing digest,
//     is unchanged.
//   - Migration 0013 -> 0014 (PostgreSQL; SQLite lives in store/sqlite).

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
	"github.com/bearice/exitward/internal/store/factory"
)

func TestPhase4HostL7InspectGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) {
			e := newDynEnv(t, st)
			fetchBundle := func() (*protocol.AgentPolicyBundle, []byte) {
				t.Helper()
				code, _, raw := phase3HTTP(t, e, "GET", "/api/v1/agent/policy", "agent-p-secret", nil, nil)
				if code != 200 {
					t.Fatalf("agent policy: %d %s", code, raw)
				}
				var env protocol.AgentPolicyEnvelope
				if err := json.Unmarshal(raw, &env); err != nil {
					t.Fatal(err)
				}
				b, err := protocol.VerifyAgentPolicyEnvelope(e.svc.Signer().PublicKey(), env, time.Now().UTC(), 5*time.Second)
				if err != nil {
					t.Fatalf("agent bundle must verify: %v", err)
				}
				return b, env.PayloadJSON
			}
			hostOf := func(b *protocol.AgentPolicyBundle, id string) protocol.PolicyHost {
				for _, h := range b.Content.Hosts {
					if h.ID == id {
						return h
					}
				}
				t.Fatalf("host %s missing from bundle", id)
				return protocol.PolicyHost{}
			}
			setMode := func(body map[string]any) (int, map[string]any) {
				t.Helper()
				code, _, raw := phase3HTTP(t, e, "POST", "/api/v1/hosts/net-p/ws-1/mode", "admin-secret", body, nil)
				var out map[string]any
				_ = json.Unmarshal(raw, &out)
				return code, out
			}

			// Existing hosts: no l7_inspect key anywhere in the signed payload.
			if code, out := setMode(map[string]any{"mode": "warn"}); code != 200 {
				t.Fatalf("baseline set_host_mode: %d %v", code, out)
			}
			_, payload := fetchBundle()
			if bytes.Contains(payload, []byte("l7_inspect")) {
				t.Fatalf("unset l7_inspect must be omitted from the canonical bundle: %s", payload)
			}

			// Invalid values are refused.
			for _, bad := range []string{"sni", "TLS_SNI", "inspect", " none"} {
				if code, out := setMode(map[string]any{"l7_inspect": bad}); code != 400 {
					t.Fatalf("l7_inspect %q: want 400, got %d %v", bad, code, out)
				}
			}

			code, out := setMode(map[string]any{"mode": "enforce_whitelist", "l7_inspect": "none"})
			if code != 200 || out["policy_changed"] != true {
				t.Fatalf("enforce + none: %d %v", code, out)
			}
			rev1 := out["revision"].(float64)
			b, payload := fetchBundle()
			if h := hostOf(b, "ws-1"); h.Mode != "enforce_whitelist" || h.L7Inspect != "none" || !bytes.Contains(payload, []byte(`"l7_inspect":"none"`)) {
				t.Fatalf("bundle host: %+v", h)
			}
			if h := hostOf(b, "ws-2"); h.L7Inspect != "" {
				t.Fatalf("other host untouched: %+v", h)
			}

			// l7_inspect alone on an enforce_whitelist host is a policy change.
			code, out = setMode(map[string]any{"l7_inspect": "tls_sni"})
			if code != 200 || out["policy_changed"] != true || out["revision"].(float64) <= rev1 {
				t.Fatalf("l7_inspect change must bump the revision: %d %v", code, out)
			}
			if !strings.Contains(out["summary"].(string), `l7_inspect "none"->"tls_sni"`) {
				t.Fatalf("summary: %v", out["summary"])
			}
			// Omitting l7_inspect leaves it unchanged.
			if code, out = setMode(map[string]any{"mode": "enforce_whitelist"}); code != 200 || out["policy_changed"] != false {
				t.Fatalf("no-op: %d %v", code, out)
			}
			if b, _ := fetchBundle(); hostOf(b, "ws-1").L7Inspect != "tls_sni" {
				t.Fatal("omitted l7_inspect must not reset it")
			}
			code, _, raw := phase3HTTP(t, e, "GET", "/api/v1/hosts/net-p/ws-1", "reader-secret", nil, nil)
			if code != 200 || !bytes.Contains(raw, []byte(`"l7_inspect":"tls_sni"`)) {
				t.Fatalf("get host: %d %s", code, raw)
			}
			code, _, raw = phase3HTTP(t, e, "GET", "/api/v1/hosts?network_id=net-p", "reader-secret", nil, nil)
			if code != 200 || !bytes.Contains(raw, []byte(`"l7_inspect":"tls_sni"`)) {
				t.Fatalf("list hosts: %d %s", code, raw)
			}
			code, _, raw = phase3HTTP(t, e, "GET", "/api/v1/audit?network_id=net-p&limit=5", "admin-secret", nil, nil)
			if code != 200 || !bytes.Contains(raw, []byte(`l7_inspect`)) {
				t.Fatalf("audit must record l7_inspect: %d %s", code, raw)
			}

			// "" resets to the gateway default and drops the key again.
			if code, out = setMode(map[string]any{"l7_inspect": ""}); code != 200 || out["policy_changed"] != true {
				t.Fatalf("reset: %d %v", code, out)
			}
			if _, payload := fetchBundle(); bytes.Contains(payload, []byte("l7_inspect")) {
				t.Fatalf("reset l7_inspect must be omitted again: %s", payload)
			}

			// MCP: set_host_mode, create_host, get_host, list_hosts.
			_, m := phase3MCP(t, e, "set_host_mode", map[string]any{"network_id": "net-p", "host_id": "ws-2", "mode": "enforce_whitelist", "l7_inspect": "none"})
			if m["error"] != nil || !strings.Contains(jsonText(t, m), `policy_changed\":true`) {
				t.Fatalf("MCP set_host_mode: %v", m)
			}
			_, m = phase3MCP(t, e, "set_host_mode", map[string]any{"network_id": "net-p", "host_id": "ws-2", "l7_inspect": "deep"})
			if !strings.Contains(jsonText(t, m), "l7_inspect must be") {
				t.Fatalf("MCP invalid l7_inspect must fail: %v", m)
			}
			_, m = phase3MCP(t, e, "create_host", map[string]any{"network_id": "net-p", "host_id": "cam-9", "role": "iot",
				"mode": "enforce_whitelist", "l7_inspect": "tls_sni", "ips": []string{"192.0.2.99"}})
			if m["error"] != nil || strings.Contains(jsonText(t, m), "isError\":true") {
				t.Fatalf("MCP create_host: %v", m)
			}
			_, m = phase3MCP(t, e, "create_host", map[string]any{"network_id": "net-p", "host_id": "cam-10", "l7_inspect": "bogus"})
			if !strings.Contains(jsonText(t, m), "l7_inspect must be") {
				t.Fatalf("MCP create_host invalid l7_inspect must fail: %v", m)
			}
			_, m = phase3MCP(t, e, "get_host", map[string]any{"network_id": "net-p", "host_id": "cam-9"})
			if !strings.Contains(jsonText(t, m), `l7_inspect\":\"tls_sni`) {
				t.Fatalf("MCP get_host: %v", m)
			}
			_, m = phase3MCP(t, e, "list_hosts", map[string]any{"network_id": "net-p"})
			if s := jsonText(t, m); !strings.Contains(s, `l7_inspect\":\"none`) || !strings.Contains(s, `l7_inspect\":\"tls_sni`) {
				t.Fatalf("MCP list_hosts: %v", m)
			}
			b, _ = fetchBundle()
			if hostOf(b, "cam-9").L7Inspect != "tls_sni" || hostOf(b, "ws-2").L7Inspect != "none" {
				t.Fatalf("bundle after MCP writes: %+v", b.Content.Hosts)
			}
		})
	}
}

func jsonText(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestPhase4MigrationPostgres upgrades a populated PostgreSQL schema from
// 0013 to 0014_host_l7_inspect: existing hosts keep every column and read
// back l7_inspect "", the column round-trips through SetHostPosture /
// CreateHost / ListHosts, and the upgrade is idempotent.
func TestPhase4MigrationPostgres(t *testing.T) {
	pgDSN := os.Getenv("EXITWARD_TEST_PG_DSN")
	if pgDSN == "" {
		t.Skip("EXITWARD_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	scoped, conn := pgSchemaBefore(t, pgDSN, "0014")
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if _, err := conn.Exec(ctx, `INSERT INTO hosts (id, network_id, display_name, role, mode, protected, agent_autonomy, notes, created_at, updated_at)
		VALUES ('ws-1', 'net-a', 'Workstation', 'workstation', 'warn', TRUE, 'none', 'seed', $1, $1)`, at); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := conn.Exec(ctx, `SELECT l7_inspect FROM hosts`); err == nil {
		t.Fatal("l7_inspect exists before 0014")
	}
	st, err := factory.Open(ctx, config.DatabaseConfig{Driver: "postgres", DSN: scoped, MaxOpenConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate 0013 -> 0014: %v", err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	var n int
	if err := conn.QueryRow(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = '0014_host_l7_inspect.sql'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("0014 not recorded: %d %v", n, err)
	}
	var mode, autonomy, notes, l7 string
	var prot bool
	var upd time.Time
	if err := conn.QueryRow(ctx, `SELECT mode, protected, agent_autonomy, notes, updated_at, l7_inspect FROM hosts WHERE id = 'ws-1'`).
		Scan(&mode, &prot, &autonomy, &notes, &upd, &l7); err != nil || mode != "warn" || !prot || autonomy != "none" || notes != "seed" || !upd.Equal(at) || l7 != "" {
		t.Fatalf("host after 0014: %s %v %s %s %v %q err=%v", mode, prot, autonomy, notes, upd, l7, err)
	}
	h, err := st.GetHost(ctx, "net-a", "ws-1")
	if err != nil || h.L7Inspect != "" {
		t.Fatalf("GetHost after 0014: %+v %v", h, err)
	}
	if err := st.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
		if err := tx.SetHostPosture(ctx, "net-a", "ws-1", "enforce_whitelist", true, "none", "none", at.Add(time.Hour)); err != nil {
			return err
		}
		return tx.CreateHost(ctx, store.HostRecord{ID: "cam-1", NetworkID: "net-a", DisplayName: "cam-1", Role: "iot", Mode: "enforce_whitelist",
			AgentAutonomy: "suggest_only", L7Inspect: "tls_sni", Context: []byte("{}"), CreatedAt: at, UpdatedAt: at}, "test")
	}); err != nil {
		t.Fatal(err)
	}
	hs, err := st.ListHosts(ctx, []string{"net-a"}, 50)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, h := range hs {
		got[h.ID] = h.L7Inspect
	}
	if got["ws-1"] != "none" || got["cam-1"] != "tls_sni" {
		t.Fatalf("l7_inspect round-trip: %v", got)
	}
}
