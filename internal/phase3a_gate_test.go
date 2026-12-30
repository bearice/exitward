package integration_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	edge "github.com/bearice/exitward/internal/agent"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

func phase3HTTP(t *testing.T, e *dynEnv, method, path, token string, body any, headers map[string]string) (int, http.Header, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, e.srv.URL+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, raw
}
func phase3MCP(t *testing.T, e *dynEnv, name string, args any) (int, map[string]any) {
	t.Helper()
	body := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}}
	status, _, raw := phase3HTTP(t, e, "POST", "/mcp", "admin-secret", body, nil)
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("MCP %s: %s", err, raw)
	}
	return status, out
}
func seedPhase3Baseline(t *testing.T, st store.Store, host, typ, target, proto string, port int, hits int64, source string) {
	t.Helper()
	now := time.Now().UTC()
	_, err := st.UpsertBaseline(context.Background(), store.BaselineRecord{NetworkID: "net-p", HostID: host, TargetType: typ, Target: target, L4Proto: proto, DstPort: port, SignalSources: source, FirstSeen: now.Add(-time.Hour), LastSeen: now, HitCount: hits})
	if err != nil {
		t.Fatal(err)
	}
}
func TestPhase3APolicyAndBootstrapGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) {
			e := newDynEnv(t, st)
			ctx := context.Background()
			e.cfg.Policy.RevisionValiditySec = 2
			// No revision still advertises the pinned public key, in REST and MCP.
			code, _, raw := phase3HTTP(t, e, "GET", "/api/v1/revisions/latest?network_id=net-p", "agent-p-secret", nil, nil)
			if code != 200 || !bytes.Contains(raw, []byte(`"public_key_b64"`)) || !bytes.Contains(raw, []byte(`"revision":0`)) {
				t.Fatalf("latest before revision: %d %s", code, raw)
			}
			_, m := phase3MCP(t, e, "get_latest_revision", map[string]any{"network_id": "net-p"})
			if m["error"] != nil || !strings.Contains(fmt.Sprint(m), "public_key_b64") {
				t.Fatalf("MCP latest: %v", m)
			}
			code, _, _ = phase3HTTP(t, e, "GET", "/api/v1/agent/policy", "admin-secret", nil, nil)
			if code != 401 {
				t.Fatalf("API token accepted as agent: %d", code)
			}
			_ = st.SeedHostCIDRBinding(ctx, store.HostCIDRBinding{NetworkID: "net-p", HostID: "ws-1", CIDR: "198.51.100.0/28", Source: "operator", CreatedAt: time.Now().UTC()})
			code, h, raw := phase3HTTP(t, e, "GET", "/api/v1/agent/policy", "agent-p-secret", nil, nil)
			if code != 200 {
				t.Fatalf("agent policy: %d %s", code, raw)
			}
			var env protocol.AgentPolicyEnvelope
			if err := json.Unmarshal(raw, &env); err != nil {
				t.Fatal(err)
			}
			bundle, err := protocol.VerifyAgentPolicyEnvelope(e.svc.Signer().PublicKey(), env, time.Now().UTC(), 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if bundle.AgentID != "gw-p" || bundle.NetworkID != "net-p" || len(bundle.Content.AddressBindings) < 2 || len(bundle.Content.CIDRBindings) != 1 {
				t.Fatalf("bundle bindings: %+v", bundle)
			}
			code, _, _ = phase3HTTP(t, e, "GET", "/api/v1/agent/policy", "agent-p-secret", nil, map[string]string{"If-None-Match": h.Get("ETag")})
			if code != 304 {
				t.Fatalf("unchanged policy: %d", code)
			}
			cfg := config.PolicySyncConfig{Enabled: true, PublicKey: base64.StdEncoding.EncodeToString(e.svc.Signer().PublicKey()), CachePath: t.TempDir() + "/cache.json", SyncIntervalSec: 30, MaxClockSkewSec: 300}
			syncer, err := edge.NewPolicySyncer(e.srv.Client(), e.srv.URL, "agent-p-secret", cfg)
			if err != nil {
				t.Fatal(err)
			}
			if changed, err := syncer.SyncOnce(ctx); err != nil || !changed {
				t.Fatalf("agent sync: changed %v err %v", changed, err)
			}
			// Baseline filters and atomic selected-rule bootstrap.
			seedPhase3Baseline(t, st, "ws-1", "domain", "good.example.org", "tcp", 443, 3, "tls_sni")
			seedPhase3Baseline(t, st, "ws-1", "domain", "second.example.org", "tcp", 443, 3, "tls_sni")
			seedPhase3Baseline(t, st, "ws-1", "domain", "thin.example.org", "tcp", 443, 1, "tls_sni")
			seedPhase3Baseline(t, st, "ws-1", "domain", "dns.example.org", "udp", 53, 3, "dns")
			seedPhase3Baseline(t, st, "ws-1", "raw_ip", "203.0.113.9", "tcp", 443, 3, "flow_only")
			seedPhase3Baseline(t, st, "ws-1", "domain", "denied.example.org", "tcp", 443, 3, "tls_sni")
			seedPhase3Baseline(t, st, "ws-1", "domain", "allowed.example.org", "tcp", 443, 3, "tls_sni")
			seedPhase3Baseline(t, st, "ws-1", "domain", "review.example.org", "tcp", 443, 3, "tls_sni")
			for _, shape := range []struct{ action, target string }{{"deny", "denied.example.org"}, {"allow", "allowed.example.org"}} {
				_, err := e.svc.Apply(ctx, e.principalFor(t, "admin-secret"), policy.Request{Operation: policy.OpUpsertRule, NetworkID: "net-p", Rule: hostRule("ws-1", shape.action, shape.target, 443), Reason: "gate"})
				if err != nil {
					t.Fatal(err)
				}
			}
			_, _, err = st.UpsertActiveReview(ctx, store.ReviewItemRecord{NetworkID: "net-p", HostID: "ws-1", TargetType: "domain", Target: "review.example.org", L4Proto: "tcp", DstPort: 443, TriggerReasons: []string{"first_seen"}, Status: "new", RiskScore: 35, EvidenceJSON: `{}`, EvidenceDigest: store.SHA256Hex([]byte(`{}`)), CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()})
			if err != nil {
				t.Fatal(err)
			}
			path := "/api/v1/hosts/net-p/ws-1/bootstrap-allowlist"
			code, _, raw = phase3HTTP(t, e, "POST", path, "admin-secret", map[string]any{"dry_run": true, "max_rules": 1}, nil)
			if code != 200 {
				t.Fatalf("preview: %d %s", code, raw)
			}
			var preview policy.BootstrapResult
			if err := json.Unmarshal(raw, &preview); err != nil {
				t.Fatal(err)
			}
			if len(preview.Candidates) != 1 || preview.Skipped.BelowThreshold != 1 || preview.Skipped.DNSOnly != 1 || preview.Skipped.RawIP != 1 || preview.Skipped.Denied != 1 || preview.Skipped.AlreadyAllowed != 1 || preview.Skipped.OpenReview != 1 || preview.Skipped.TruncatedByMaxRules != 1 {
				t.Fatalf("preview filtering: %+v", preview)
			}
			code, _, _ = phase3HTTP(t, e, "POST", path, "admin-secret", map[string]any{"dry_run": false, "max_rules": 1, "expected_candidate_digest": "stale"}, nil)
			if code != 409 {
				t.Fatalf("candidate CAS: %d", code)
			}
			body := map[string]any{"dry_run": false, "only_keys": []string{"domain|good.example.org|tcp|443"}, "expected_state_version": preview.StateVersion, "reason": "gate bootstrap"}
			beforeRevision, err := st.GetLatestRevision(ctx, "net-p")
			if err != nil {
				t.Fatal(err)
			}
			beforeAudit, err := st.ListAuditLog(ctx, []string{"net-p"}, 200)
			if err != nil {
				t.Fatal(err)
			}
			code, _, raw = phase3HTTP(t, e, "POST", path, "admin-secret", body, map[string]string{"Idempotency-Key": "bootstrap-once"})
			if code != 200 {
				t.Fatalf("commit: %d %s", code, raw)
			}
			var committed policy.BootstrapResult
			_ = json.Unmarshal(raw, &committed)
			if len(committed.CreatedRuleIDs) != 1 || committed.Revision == 0 || committed.AuditID == "" {
				t.Fatalf("commit result: %+v", committed)
			}
			afterAudit, err := st.ListAuditLog(ctx, []string{"net-p"}, 200)
			if err != nil {
				t.Fatal(err)
			}
			foundBootstrapAudit := false
			for _, a := range afterAudit {
				if a.ID == committed.AuditID && a.Action == policy.OpBootstrapAllowlist {
					foundBootstrapAudit = true
				}
			}
			if committed.Revision != beforeRevision.Revision+1 || len(afterAudit) != len(beforeAudit)+1 || !foundBootstrapAudit {
				t.Fatalf("bootstrap should write one revision and audit: result=%+v audit=%d to %d", committed, len(beforeAudit), len(afterAudit))
			}
			code, _, raw = phase3HTTP(t, e, "POST", path, "admin-secret", body, map[string]string{"Idempotency-Key": "bootstrap-once"})
			if code != 200 || !bytes.Contains(raw, []byte(`"replayed":true`)) {
				t.Fatalf("idempotent replay: %d %s", code, raw)
			}
			_, m = phase3MCP(t, e, "bootstrap_host_allowlist", map[string]any{"network_id": "net-p", "host_id": "ws-1", "dry_run": true, "only_keys": []string{"domain|second.example.org|tcp|443"}})
			if m["error"] != nil || !strings.Contains(fmt.Sprint(m), "second.example.org") {
				t.Fatalf("MCP preview: %v", m)
			}
			code, _, raw = phase3HTTP(t, e, "GET", "/api/v1/agent/policy", "agent-p-secret", nil, nil)
			if code != 200 {
				t.Fatalf("updated bundle: %d %s", code, raw)
			}
			_ = json.Unmarshal(raw, &env)
			bundle, err = protocol.VerifyAgentPolicyEnvelope(e.svc.Signer().PublicKey(), env, time.Now().UTC(), 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if bundle.PolicyRevision != committed.Revision || len(bundle.Content.MandatoryDenies) != 1 {
				t.Fatalf("revision/denies: %+v", bundle)
			}
			// A revision-independent observed host changes live content and must sync.
			if changed, err := syncer.SyncOnce(ctx); err != nil || !changed {
				t.Fatalf("sync revised policy: %v %v", changed, err)
			}
			priorSHA := bundle.PolicyRevisionSHA256
			_, err = st.EnsureObservedHost(ctx, store.HostRecord{ID: "mac-02005e000009", NetworkID: "net-p", DisplayName: "Observed device", Role: "unknown", Mode: "observe", AgentAutonomy: "suggest_only", NameSource: "auto", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()})
			if err != nil {
				t.Fatal(err)
			}
			code, _, raw = phase3HTTP(t, e, "GET", "/api/v1/agent/policy", "agent-p-secret", nil, nil)
			if code != 200 {
				t.Fatalf("observed-host bundle: %d %s", code, raw)
			}
			_ = json.Unmarshal(raw, &env)
			newBundle, err := protocol.VerifyAgentPolicyEnvelope(e.svc.Signer().PublicKey(), env, time.Now().UTC(), 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if newBundle.PolicyRevision != bundle.PolicyRevision || newBundle.PolicyRevisionSHA256 != priorSHA || newBundle.ContentSHA256 == bundle.ContentSHA256 {
				t.Fatalf("false revision equivocation: before=%+v after=%+v", bundle, newBundle)
			}
			if changed, err := syncer.SyncOnce(ctx); err != nil || !changed {
				t.Fatalf("sync observed host: %v %v", changed, err)
			}
			// Both protected hosts and raw-IP inclusion need a confirmation token.
			seedPhase3Baseline(t, st, "srv-1", "domain", "protected.example.org", "tcp", 443, 3, "tls_sni")
			protectedPath := "/api/v1/hosts/net-p/srv-1/bootstrap-allowlist"
			protectedBody := map[string]any{"dry_run": false, "reason": "protected bootstrap"}
			code, _, raw = phase3HTTP(t, e, "POST", protectedPath, "admin-secret", map[string]any{"dry_run": true, "reason": "protected bootstrap"}, nil)
			var protectedPreview policy.BootstrapResult
			if code != 200 || json.Unmarshal(raw, &protectedPreview) != nil || protectedPreview.ConfirmationToken == "" {
				t.Fatalf("protected preview: %d %s", code, raw)
			}
			code, _, raw = phase3HTTP(t, e, "POST", protectedPath, "admin-secret", protectedBody, nil)
			var confirm struct {
				Preview policy.BootstrapResult `json:"preview"`
			}
			if code != 428 || json.Unmarshal(raw, &confirm) != nil || confirm.Preview.ConfirmationToken == "" {
				t.Fatalf("protected confirmation: %d %s", code, raw)
			}
			protectedBody["confirmation_token"] = protectedPreview.ConfirmationToken
			protectedBody["expected_candidate_digest"] = protectedPreview.CandidateDigest
			protectedBody["expected_state_version"] = protectedPreview.StateVersion
			code, _, raw = phase3HTTP(t, e, "POST", protectedPath, "admin-secret", protectedBody, nil)
			if code != 200 {
				t.Fatalf("protected commit: %d %s", code, raw)
			}
			rawArgs := map[string]any{"network_id": "net-p", "host_id": "ws-1", "include_raw_ip": true, "only_keys": []string{"raw_ip|203.0.113.9|tcp|443"}, "reason": "raw bootstrap"}
			_, m = phase3MCP(t, e, "bootstrap_host_allowlist", rawArgs)
			if errorObj, ok := m["error"].(map[string]any); !ok || errorObj["code"] != float64(-32010) || !strings.Contains(fmt.Sprint(errorObj["message"]), "confirmation_token=") {
				t.Fatalf("MCP raw confirmation: %v", m)
			}
			rawBody := map[string]any{"dry_run": false, "include_raw_ip": true, "only_keys": []string{"raw_ip|203.0.113.9|tcp|443"}, "reason": "raw bootstrap"}
			code, _, raw = phase3HTTP(t, e, "POST", path, "admin-secret", rawBody, nil)
			if code != 428 || json.Unmarshal(raw, &confirm) != nil || confirm.Preview.ConfirmationToken == "" {
				t.Fatalf("raw confirmation: %d %s", code, raw)
			}
			rawBody["confirmation_token"] = confirm.Preview.ConfirmationToken
			code, _, raw = phase3HTTP(t, e, "POST", path, "admin-secret", rawBody, nil)
			if code != 200 {
				t.Fatalf("raw commit: %d %s", code, raw)
			}
			// The dry-run correlator uses strict allowlist evaluation without
			// changing network traffic or losing observe-mode behavior.
			e.send(t, auditTLS("warn-old", "192.0.2.21", "second.example.org", 41001))
			warn := e.reviewsFor(t, "ws-1", "second.example.org")
			var warnEvidence map[string]any
			if len(warn) == 1 {
				_ = json.Unmarshal([]byte(warn[0].EvidenceJSON), &warnEvidence)
			}
			if len(warn) != 1 || !contains(warn[0].TriggerReasons, "unapproved_egress") || warnEvidence["would_block"] != true {
				t.Fatalf("pre-existing warn baseline: %+v", warn)
			}
			e.send(t, auditTLS("warn-allowed", "192.0.2.21", "good.example.org", 41002))
			if got := e.reviewsFor(t, "ws-1", "good.example.org"); len(got) != 0 {
				t.Fatalf("allowlisted warn noise: %+v", got)
			}
			e.send(t, auditTLS("warn-denied", "192.0.2.21", "denied.example.org", 41003))
			denied := e.reviewsFor(t, "ws-1", "denied.example.org")
			if len(denied) != 1 || !contains(denied[0].TriggerReasons, "policy_denied") || !strings.Contains(denied[0].EvidenceJSON, `"matched_rule_id"`) {
				t.Fatalf("warn explicit deny: %+v", denied)
			}
			nowRule := time.Now().UTC()
			if err := st.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
				return tx.InsertRule(ctx, store.PolicyRuleRecord{ID: store.NewID(), NetworkID: "net-p", ScopeType: "host", ScopeID: "srv-1", Action: "deny", MatchType: "exact_domain", Pattern: "observe-denied.example.org", L4Proto: "tcp", DstPort: 443, Kind: "permanent", Enabled: true, CreatedAt: nowRule})
			}); err != nil {
				t.Fatal(err)
			}
			e.send(t, auditTLS("obs-denied", "192.0.2.22", "observe-denied.example.org", 41004))
			observe := e.reviewsFor(t, "srv-1", "observe-denied.example.org")
			if len(observe) != 1 || !contains(observe[0].TriggerReasons, "policy_denied") {
				t.Fatalf("observe explicit deny: %+v", observe)
			}
			// Idle bundles renew before the last half of their validity.
			code, etagHeader, _ := phase3HTTP(t, e, "GET", "/api/v1/agent/policy", "agent-p-secret", nil, nil)
			if code != 200 {
				t.Fatal(code)
			}
			time.Sleep(1100 * time.Millisecond)
			code, newHeader, _ := phase3HTTP(t, e, "GET", "/api/v1/agent/policy", "agent-p-secret", nil, map[string]string{"If-None-Match": etagHeader.Get("ETag")})
			if code != 200 || newHeader.Get("ETag") == etagHeader.Get("ETag") {
				t.Fatalf("proactive TTL refresh: %d old=%s new=%s", code, etagHeader.Get("ETag"), newHeader.Get("ETag"))
			}
		})
	}
}

// These cases reproduce the adversarial F1-F4 and F6 probes against every
// configured dialect. Each case uses a fresh migrated store and inventory.
func TestPhase3AAuditRegressionGate(t *testing.T) {
	for _, driver := range []string{"sqlite", "postgres"} {
		if driver == "postgres" && os.Getenv("EXITWARD_TEST_PG_DSN") == "" {
			continue
		}
		t.Run(driver, func(t *testing.T) {
			fresh := func(t *testing.T) (*dynEnv, store.Store) {
				t.Helper()
				stores := openTestStores(t)
				st := stores[0]
				if driver == "postgres" {
					st = stores[1]
				}
				return newDynEnv(t, st), st
			}
			t.Run("F1 exempt baseline", func(t *testing.T) {
				e, st := fresh(t)
				now := time.Now().UTC()
				_, err := st.UpsertBaseline(context.Background(), store.BaselineRecord{NetworkID: "net-p", HostID: "ws-1", TargetType: "domain", Target: "exempted.example.org", L4Proto: "tcp", DstPort: 443, SignalSources: "tls_sni", FirstSeen: now.Add(-time.Hour), LastSeen: now, HitCount: 5, ExemptOnly: true})
				if err != nil {
					t.Fatal(err)
				}
				code, _, raw := phase3HTTP(t, e, "POST", "/api/v1/hosts/net-p/ws-1/bootstrap-allowlist", "admin-secret", map[string]any{"dry_run": true}, nil)
				var res policy.BootstrapResult
				if err := json.Unmarshal(raw, &res); err != nil {
					t.Fatal(err)
				}
				if code != 200 || len(res.Candidates) != 0 || res.Skipped.ExemptOnly != 1 {
					t.Fatalf("exempt baseline offered: status=%d result=%+v", code, res)
				}
			})
			t.Run("F2 empty selection", func(t *testing.T) {
				e, st := fresh(t)
				seedPhase3Baseline(t, st, "ws-1", "domain", "a.example.org", "tcp", 443, 3, "tls_sni")
				code, _, raw := phase3HTTP(t, e, "POST", "/api/v1/hosts/net-p/ws-1/bootstrap-allowlist", "admin-secret", map[string]any{"dry_run": false, "only_keys": []string{}}, nil)
				if code != 400 {
					t.Fatalf("empty selection status=%d %s", code, raw)
				}
				rules, err := st.ListActivePolicyRules(context.Background(), "net-p", time.Now().UTC())
				if err != nil || len(rules) != 0 {
					t.Fatalf("rules after rejected selection=%v err=%v", rules, err)
				}
			})
			t.Run("F3 deny review cap", func(t *testing.T) {
				e, st := fresh(t)
				e.cfg.Limits.MaxActiveReviewsPerHost = 1
				now := time.Now().UTC()
				_, _, err := st.UpsertActiveReview(context.Background(), store.ReviewItemRecord{NetworkID: "net-p", HostID: "srv-1", TargetType: "domain", Target: "filler.example.org", L4Proto: "tcp", DstPort: 443, TriggerReasons: []string{"first_seen"}, Status: "new", RiskScore: 35, EvidenceJSON: `{}`, EvidenceDigest: store.SHA256Hex([]byte(`{}`)), CreatedAt: now, UpdatedAt: now})
				if err != nil {
					t.Fatal(err)
				}
				phase3AuditRule(t, st, "srv-1", "deny", "ip_cidr", "203.0.113.50/32")
				e.send(t, e.flow("f-denied", "192.0.2.22", "203.0.113.50", "tcp", 41001, 8443))
				items := e.reviewsFor(t, "srv-1", "203.0.113.50")
				if len(items) != 1 || !slices.Contains(items[0].TriggerReasons, "policy_denied") {
					t.Fatalf("deny lost under review cap: %+v", items)
				}
				if exists, err := st.BaselineExists(context.Background(), "net-p", "srv-1", "raw_ip", "203.0.113.50", "tcp", 8443); err != nil || !exists {
					t.Fatalf("denied raw IP flow lost its baseline: exists=%v err=%v", exists, err)
				}
				if !strings.Contains(items[0].EvidenceJSON, `"bytes_out"`) || !strings.Contains(items[0].EvidenceJSON, `"duration_sec"`) {
					t.Fatalf("denied raw IP review lost flow evidence: %s", items[0].EvidenceJSON)
				}
			})
			t.Run("F4 cardinality cap", func(t *testing.T) {
				e, st := fresh(t)
				e.cfg.Limits.MaxNewBaselinesPerHostHour = 2
				phase3AuditRule(t, st, "ws-1", "deny", "exact_domain", "exfil.example.org")
				e.send(t, auditTLS("c1", "192.0.2.21", "noise1.example.org", 42001), auditTLS("c2", "192.0.2.21", "noise2.example.org", 42002))
				e.send(t, auditTLS("c3", "192.0.2.21", "exfil.example.org", 42003))
				items := e.reviewsFor(t, "ws-1", "exfil.example.org")
				if len(items) != 1 || !slices.Contains(items[0].TriggerReasons, "policy_denied") {
					t.Fatalf("deny lost under cardinality cap: %+v", items)
				}
			})
			t.Run("F6 dismissed warn review", func(t *testing.T) {
				e, st := fresh(t)
				seedPhase3Baseline(t, st, "ws-1", "domain", "legacy.example.org", "tcp", 443, 5, "tls_sni")
				e.send(t, auditTLS("w1", "192.0.2.21", "legacy.example.org", 43001))
				items := e.reviewsFor(t, "ws-1", "legacy.example.org")
				if len(items) != 1 {
					t.Fatalf("initial review: %+v", items)
				}
				it := items[0]
				code, _, raw := phase3HTTP(t, e, "POST", "/api/v1/reviews/"+it.ID+"/resolve", "admin-secret", map[string]any{"action": "dismiss", "expected_version": it.Version, "expected_evidence_digest": it.EvidenceDigest, "reason": "known legacy"}, nil)
				if code != 200 {
					t.Fatalf("dismiss status=%d %s", code, raw)
				}
				e.send(t, auditTLS("w2", "192.0.2.21", "legacy.example.org", 43002))
				if got := e.reviewsFor(t, "ws-1", "legacy.example.org"); len(got) != 1 {
					t.Fatalf("dismissed review re-raised: %+v", got)
				}
			})
		})
	}
}

func phase3AuditRule(t *testing.T, st store.Store, host, action, match, pattern string) {
	t.Helper()
	ctx := context.Background()
	if err := st.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
		return tx.InsertRule(ctx, store.PolicyRuleRecord{ID: store.NewID(), NetworkID: "net-p", ScopeType: "host", ScopeID: host, Action: action, MatchType: match, Pattern: pattern, L4Proto: "any", DstPort: 0, Kind: "permanent", Enabled: true, CreatedAt: time.Now().UTC()})
	}); err != nil {
		t.Fatal(err)
	}
}

func TestPhase3AAuditF5SignedHighWater(t *testing.T) {
	signer, err := policy.GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	mk := func(rev int64, issued time.Time) protocol.AgentPolicyEnvelope {
		c := protocol.AgentPolicyContent{Hosts: []protocol.PolicyHost{}, AddressBindings: []protocol.PolicyAddressBinding{}, CIDRBindings: []protocol.PolicyCIDRBinding{}, Rules: []protocol.PolicyRule{}, MandatoryDenies: []protocol.PolicyMandatoryDeny{}}
		cd, _ := c.ContentDigest()
		pcd, _ := (protocol.PolicyContent{Hosts: c.Hosts, Rules: c.Rules}).ContentDigest()
		b := protocol.AgentPolicyBundle{SchemaVersion: protocol.AgentPolicySchemaV1, AgentID: "gw-p", NetworkID: "net-p", PolicyRevision: rev, StateVersion: rev, PolicyRevisionSHA256: store.SHA256Hex([]byte{byte(rev)}), PolicyContentSHA256: pcd, ContentSHA256: cd, IssuedAt: issued.Format(time.RFC3339Nano), ValidUntil: issued.Add(time.Hour).Format(time.RFC3339Nano), KeyID: signer.KeyID(), Enforcement: protocol.EnforcementDesiredOnly, Content: c}
		raw, _ := json.Marshal(b)
		sha, sig := signer.Sign(raw)
		return protocol.AgentPolicyEnvelope{PayloadJSON: raw, SHA256: sha, SignatureEd25519: sig}
	}
	now := time.Now().UTC()
	current := mk(5, now.Add(-time.Minute))
	old := mk(3, now.Add(-10*time.Minute))
	serve := current
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"`+serve.SHA256+`"`)
		_ = json.NewEncoder(w).Encode(serve)
	}))
	defer srv.Close()
	cfg := config.PolicySyncConfig{Enabled: true, PublicKey: base64.StdEncoding.EncodeToString(signer.PublicKey()), CachePath: t.TempDir() + "/cache.json", SyncIntervalSec: 30, MaxClockSkewSec: 300}
	first, err := edge.NewPolicySyncer(srv.Client(), srv.URL, "tok", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(cfg.CachePath + ".hwm"); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("signed HWM mode: %v %v", fi, err)
	}
	serve = old
	if err := os.WriteFile(cfg.CachePath, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	restarted, err := edge.NewPolicySyncer(srv.Client(), srv.URL, "tok", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.LoadCache(); err == nil || restarted.Status().Status != "error" {
		t.Fatalf("corrupt cache accepted: status=%+v err=%v", restarted.Status(), err)
	}
	if changed, err := restarted.SyncOnce(context.Background()); err == nil || changed {
		t.Fatalf("rollback accepted after corrupt cache: changed=%v err=%v", changed, err)
	}
	serve = current
	if changed, err := restarted.SyncOnce(context.Background()); err != nil || !changed {
		t.Fatalf("identical signed sidecar bundle did not restore corrupt cache: changed=%v err=%v", changed, err)
	}
	if bundle, sha := restarted.Snapshot(); bundle == nil || bundle.PolicyRevision != 5 || sha != current.SHA256 {
		t.Fatalf("restored bundle mismatch: bundle=%+v sha=%s", bundle, sha)
	}
	if restarted.Status().Status != "ok" {
		t.Fatalf("restored bundle status=%+v", restarted.Status())
	}
	// A forged high-water value inside the cache must not replace the signed
	// sidecar. The original signed bundle remains the only trusted watermark.
	var forged map[string]any
	if err := json.Unmarshal(mustJSON(t, map[string]any{"envelope": current}), &forged); err != nil {
		t.Fatal(err)
	}
	forged["high_water"] = map[string]any{"agent_id": "gw-p", "network_id": "net-p", "policy_revision": 999999}
	if err := os.WriteFile(cfg.CachePath, mustJSON(t, forged), 0600); err != nil {
		t.Fatal(err)
	}
	restarted, err = edge.NewPolicySyncer(srv.Client(), srv.URL, "tok", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.LoadCache(); err == nil {
		t.Fatal("forged cache high-water accepted")
	}
	serve = mk(6, now.Add(time.Second))
	if _, err := restarted.SyncOnce(context.Background()); err != nil {
		t.Fatalf("signed newer policy blocked by forged cache HWM: %v", err)
	}
	if err := os.WriteFile(cfg.CachePath, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.CachePath+".hwm", []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	blocked, err := edge.NewPolicySyncer(srv.Client(), srv.URL, "tok", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := blocked.LoadCache(); err == nil {
		t.Fatal("accepted two corrupt signed copies")
	}
	if changed, err := blocked.SyncOnce(context.Background()); err == nil || changed {
		t.Fatalf("accepted policy without a trusted high-water mark: changed=%v err=%v", changed, err)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
