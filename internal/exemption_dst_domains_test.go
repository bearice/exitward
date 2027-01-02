package integration_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

func p2SNIFlow(id, src, dst, proto string, srcPort, dstPort int, sni string, start time.Time, durSec int) []protocol.TelemetryEvent {
	has := true
	end := start.Add(time.Duration(durSec) * time.Second)
	l7 := protocol.TelemetryEvent{
		Kind: protocol.EventKindL7Observation, EventID: id + "-l7",
		SensorInstanceID: "s1", SensorRunID: "r1", SensorFlowID: id, ObservedAt: start,
		L7: &protocol.L7Observation{
			SrcIP: src, SrcPort: srcPort, DstIP: dst, DstPort: dstPort,
			L4Proto: proto, AppProto: "tls", SNI: sni, HasSNI: &has,
		},
	}
	fl := p2Flow(id, src, dst, proto, srcPort, dstPort, start, durSec)
	fl.ObservedAt = end
	fl.Flow.AppProto = "tls"
	return []protocol.TelemetryEvent{l7, fl}
}

// TestExemptionDstDomains verifies end-to-end REST/MCP validation, persistence,
// and correlator raw-IP verified-name matching (SQLite + PostgreSQL).
func TestExemptionDstDomains(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) {
			e := newTriageP2Env(t, st)
			body := func(extra map[string]any) map[string]any {
				b := map[string]any{
					"network_id": "net-p", "scope_type": "host", "scope_id": "ws-1",
					"proto": "tcp", "dst_ports": []int{443},
					"dst_domains": []string{" *.Discord.GG. "},
					"reason":      "discord raw-ip reconnects",
				}
				for k, v := range extra {
					b[k] = v
				}
				return b
			}
			for i, bad := range []map[string]any{
				body(map[string]any{"dst_domains": []string{"*.com"}}),
				body(map[string]any{"dst_domains": []string{"not valid"}}),
				body(map[string]any{"dst_ports": []int{}}),
			} {
				if code, _, out := e.hc.do("POST", "admin-secret", "/api/v1/exemptions", "", bad); code != http.StatusBadRequest {
					t.Fatalf("bad dst_domains exemption %d: want 400, got %d %v", i, code, out)
				}
			}

			code, _, created := e.hc.do("POST", "admin-secret", "/api/v1/exemptions", "", body(nil))
			if code != http.StatusCreated {
				t.Fatalf("create dst_domains exemption: %d %v", code, created)
			}
			fe, _ := created["flow_exemption"].(map[string]any)
			if got, _ := json.Marshal(fe["dst_domains"]); string(got) != `["*.discord.gg"]` {
				t.Fatalf("canonical dst_domains: %s (%v)", got, fe)
			}
			if s, _ := created["summary"].(string); !strings.Contains(s, "dst_domains=[*.discord.gg]") {
				t.Fatalf("summary lacks dst_domains: %q", s)
			}

			// REST list and MCP tools/list expose dst_domains.
			code, _, list := e.hc.do("GET", "reader-secret", "/api/v1/exemptions?network_id=net-p", "", nil)
			if code != http.StatusOK || !strings.Contains(string(mustJSON(t, list)), `"dst_domains":["*.discord.gg"]`) {
				t.Fatalf("list exemptions: %d %v", code, list)
			}
			tools := callMCPRaw(t, e.srv.URL+"/mcp", "admin-secret", "tools/list", map[string]any{})
			if !strings.Contains(string(mustJSON(t, tools)), `"dst_domains"`) {
				t.Fatal("MCP create_flow_exemption schema lacks dst_domains")
			}

			at := e.now.Add(-time.Hour)
			// 1. Named flow to 162.159.133.234, then raw-IP follow-up -> exempt.
			e.send(t, p2SNIFlow("dd-sni-1", "192.0.2.21", "162.159.133.234", "tcp", 40000, 443, "gateway-us-east1-d.discord.gg", at, 1)...)
			e.send(t, p2Flow("dd-raw-1", "192.0.2.21", "162.159.133.234", "tcp", 40001, 443, at.Add(10*time.Minute), 1))
			if n := len(e.reviewsFor(t, "ws-1", "162.159.133.234")); n != 0 {
				t.Fatalf("verified-name raw-IP flow raised %d reviews", n)
			}

			// 2. Rotating address with its own recent SNI flow -> also exempt.
			e.send(t, p2SNIFlow("dd-sni-rot", "192.0.2.21", "162.159.134.234", "tcp", 40002, 443, "gateway-us-east1-d.discord.gg", at, 1)...)
			e.send(t, p2Flow("dd-raw-rot", "192.0.2.21", "162.159.134.234", "tcp", 40003, 443, at.Add(15*time.Minute), 1))
			if n := len(e.reviewsFor(t, "ws-1", "162.159.134.234")); n != 0 {
				t.Fatalf("rotated verified-name raw-IP flow raised %d reviews", n)
			}

			// 3. Different host (ws-2) never inherits ws-1's verified name.
			e.send(t, p2Flow("dd-other-host", "192.0.2.23", "162.159.133.234", "tcp", 40004, 443, at.Add(10*time.Minute), 1))
			if n := len(e.reviewsFor(t, "ws-2", "162.159.133.234")); n != 1 {
				t.Fatalf("other host raw-IP flow: %d reviews, want 1", n)
			}

			// 4. Different port/proto on ws-1 is still reviewed.
			e.send(t, p2Flow("dd-wrong-port", "192.0.2.21", "162.159.133.234", "tcp", 40005, 8443, at.Add(10*time.Minute), 1))
			if n := len(e.reviewsFor(t, "ws-1", "162.159.133.234")); n != 1 {
				t.Fatalf("wrong-port raw-IP flow: %d reviews, want 1", n)
			}

			// 5. Unverified IP (no matching named flow) is still reviewed.
			e.send(t, p2Flow("dd-unverified", "192.0.2.21", "162.159.199.99", "tcp", 40006, 443, at.Add(10*time.Minute), 1))
			if n := len(e.reviewsFor(t, "ws-1", "162.159.199.99")); n != 1 {
				t.Fatalf("unverified raw-IP flow: %d reviews, want 1", n)
			}

			// 6. Stale named flow (> 24h earlier) does not exempt.
			e.send(t, p2SNIFlow("dd-stale-sni", "192.0.2.21", "162.159.135.234", "tcp", 40007, 443, "gateway-us-east1-d.discord.gg", at.Add(-25*time.Hour), 1)...)
			e.send(t, p2Flow("dd-stale-raw", "192.0.2.21", "162.159.135.234", "tcp", 40009, 443, at.Add(10*time.Minute), 1))
			if n := len(e.reviewsFor(t, "ws-1", "162.159.135.234")); n != 1 {
				t.Fatalf("stale-SNI raw-IP flow: %d reviews, want 1", n)
			}

			// 7. Unrelated SNI on the same IP does not exempt.
			e.send(t, p2SNIFlow("dd-evil-sni", "192.0.2.21", "162.159.136.234", "tcp", 40010, 443, "evil.example", at, 1)...)
			e.send(t, p2Flow("dd-evil-raw", "192.0.2.21", "162.159.136.234", "tcp", 40011, 443, at.Add(10*time.Minute), 1))
			if n := len(e.reviewsFor(t, "ws-1", "162.159.136.234")); n != 1 {
				t.Fatalf("unrelated-SNI raw-IP flow: %d reviews, want 1", n)
			}

			// 8. Apex discord.gg does not match *.discord.gg (subdomains only).
			e.send(t, p2SNIFlow("dd-apex-sni", "192.0.2.21", "162.159.137.234", "tcp", 40012, 443, "discord.gg", at, 1)...)
			e.send(t, p2Flow("dd-apex-raw", "192.0.2.21", "162.159.137.234", "tcp", 40013, 443, at.Add(10*time.Minute), 1))
			if n := len(e.reviewsFor(t, "ws-1", "162.159.137.234")); n != 1 {
				t.Fatalf("apex-SNI raw-IP flow: %d reviews, want 1", n)
			}

			// 9. Explicit IP deny MUST still raise a policy_denied review even
			//    when a dst_domains exemption matches (both skip_baseline=true
			//    and skip_baseline=false).
			for _, skipBase := range []bool{true, false} {
				hostID := "ws-1"
				hostIP := "192.0.2.21"
				dstIP := "162.159.140.234"
				if !skipBase {
					hostID = "ws-2"
					hostIP = "192.0.2.23"
					dstIP = "162.159.141.234"
				}
				code, _, created := e.hc.do("POST", "admin-secret", "/api/v1/exemptions", "", map[string]any{
					"network_id": "net-p", "scope_type": "host", "scope_id": hostID,
					"proto": "tcp", "dst_ports": []int{443},
					"dst_domains":   []string{"*.discord.gg"},
					"skip_baseline": skipBase,
					"reason":        "deny regression",
				})
				if code != http.StatusCreated {
					t.Fatalf("skip_baseline=%v create exemption: %d %v", skipBase, code, created)
				}
				if err := st.WithPolicyTx(context.Background(), func(tx store.PolicyTx) error {
					return tx.InsertRule(context.Background(), store.PolicyRuleRecord{
						ID: store.NewID(), NetworkID: "net-p", ScopeType: "host", ScopeID: hostID,
						Action: "deny", MatchType: "ip_cidr", Pattern: dstIP + "/32", L4Proto: "tcp", DstPort: 443,
						CreatedBy: "test", Reason: "explicit deny", Enabled: true, CreatedAt: at, Kind: "permanent",
					})
				}); err != nil {
					t.Fatalf("insert deny rule: %v", err)
				}
				e.send(t, p2SNIFlow("deny-sni-"+hostID, hostIP, dstIP, "tcp", 41000, 443, "gateway-us-east1-d.discord.gg", at, 1)...)
				e.send(t, p2Flow("deny-raw-"+hostID, hostIP, dstIP, "tcp", 41001, 443, at.Add(5*time.Minute), 1))
				revs := e.reviewsFor(t, hostID, dstIP)
				if len(revs) != 1 || !slices.Contains(revs[0].TriggerReasons, "policy_denied") {
					t.Fatalf("skip_baseline=%v explicit deny hidden by dst_domains exemption: revs=%+v", skipBase, revs)
				}
			}

			// 10. large_upload MUST still fire on a dst_domains-exempted raw-IP
			//     flow (both skip_baseline=true and skip_baseline=false), while
			//     periodic beacon_suspected reconnects stay suppressed.
			for _, skipBase := range []bool{true, false} {
				hostID := "ws-1"
				hostIP := "192.0.2.21"
				beaconIP := "162.159.142.234"
				uploadIP := "162.159.143.234"
				if !skipBase {
					hostID = "ws-2"
					hostIP = "192.0.2.23"
					beaconIP = "162.159.144.234"
					uploadIP = "162.159.145.234"
				}
				code, _, created := e.hc.do("POST", "admin-secret", "/api/v1/exemptions", "", map[string]any{
					"network_id": "net-p", "scope_type": "host", "scope_id": hostID,
					"proto": "tcp", "dst_ports": []int{443},
					"dst_domains":   []string{"*.discord.gg"},
					"skip_baseline": skipBase,
					"reason":        "upload and beacon regression",
				})
				if code != http.StatusCreated {
					t.Fatalf("skip_baseline=%v create exemption: %d %v", skipBase, code, created)
				}
				// Periodic ~41s raw-IP reconnects (like Discord gateway) stay suppressed.
				e.send(t, p2SNIFlow("bcn-sni-"+hostID, hostIP, beaconIP, "tcp", 42000, 443, "gateway-us-east1-d.discord.gg", at, 1)...)
				for i := 1; i <= 5; i++ {
					e.send(t, p2Flow("bcn-raw-"+hostID+"-"+string(rune('0'+i)), hostIP, beaconIP, "tcp", 42000+i, 443, at.Add(time.Duration(i*41)*time.Second), 0))
				}
				if revs := e.reviewsFor(t, hostID, beaconIP); len(revs) != 0 {
					t.Fatalf("skip_baseline=%v periodic gateway reconnects raised review: %+v", skipBase, revs)
				}
				// Large upload (> DefaultLargeUploadBytes) MUST still fire.
				e.send(t, p2SNIFlow("upl-sni-"+hostID, hostIP, uploadIP, "tcp", 43000, 443, "gateway-us-east1-d.discord.gg", at, 1)...)
				big := p2Flow("upl-raw-"+hostID, hostIP, uploadIP, "tcp", 43001, 443, at.Add(5*time.Minute), 10)
				big.Flow.BytesOut = config.DefaultLargeUploadBytes + 1024
				e.send(t, big)
				revs := e.reviewsFor(t, hostID, uploadIP)
				if len(revs) != 1 || !slices.Contains(revs[0].TriggerReasons, "large_upload") {
					t.Fatalf("skip_baseline=%v large_upload suppressed by dst_domains exemption: revs=%+v", skipBase, revs)
				}
			}
		})
	}
}
