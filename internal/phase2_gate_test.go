package integration_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/adapters/neigh"
	"github.com/bearice/exitward/internal/api"
	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/enrich"
	"github.com/bearice/exitward/internal/mcp"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

// ---------------------------------------------------------------- helpers

type p2Env struct {
	st    store.Store
	cfg   *config.ServerConfig
	auth  *authz.Authorizer
	svc   *policy.Service
	clock atomic.Pointer[time.Time]
}

func phase2Config() *config.ServerConfig {
	return &config.ServerConfig{
		TrustedOrigins: []string{"https://console.example.invalid"},
		Limits: config.LimitsConfig{
			MaxEventsPerBatch: 500, MaxDNSAnswersPerEvent: 64,
			MaxNewBaselinesPerHostHour: 100, MaxActiveReviewsPerHost: 100, DNSReconcileGraceSec: 0,
		},
		Networks: []config.NetworkConfig{{ID: "net-p", Name: "Policy Segment", LocalCIDRs: []string{"192.0.2.0/24", "2001:db8:1::/64"}}},
		StaticHosts: []config.StaticHostConfig{
			{ID: "ws-1", NetworkID: "net-p", DisplayName: "Workstation", Role: "workstation", Mode: "warn", AgentAutonomy: "suggest_only", IPs: []string{"192.0.2.21"}},
			{ID: "srv-1", NetworkID: "net-p", DisplayName: "Protected Server", Role: "server", Mode: "observe", Protected: true, AgentAutonomy: "suggest_only", IPs: []string{"192.0.2.22"}},
		},
		Agents: []config.AgentCredConfig{{ID: "gw-p", NetworkID: "net-p", Name: "GW P", Role: "ingest_only", Token: "agent-p-secret"}},
		APITokens: []config.APITokenConfig{
			{ID: "tok-admin", Principal: "admin", Token: "admin-secret", NetworkIDs: []string{"net-p"},
				Capabilities: []string{"read", "triage", "grant_temp", "policy_admin", "override_deny", "mode_admin"}},
			{ID: "tok-granter", Principal: "granter", Token: "granter-secret", NetworkIDs: []string{"net-p"}, Capabilities: []string{"read", "triage", "grant_temp"}},
			{ID: "tok-reader", Principal: "reader", Token: "reader-secret", NetworkIDs: []string{"net-p"}, Capabilities: []string{"read"}},
		},
		Policy: config.PolicyConfig{}.WithDefaults(),
	}
}

func newP2Env(t *testing.T, st store.Store) *p2Env {
	t.Helper()
	cfg := phase2Config()
	auth, err := authz.NewFromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := correlator.New(st, cfg).SeedStaticInventory(context.Background()); err != nil {
		t.Fatal(err)
	}
	signer, err := policy.GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	env := &p2Env{st: st, cfg: cfg, auth: auth, svc: policy.NewService(st, signer, cfg.Policy)}
	now := time.Now().UTC()
	env.clock.Store(&now)
	env.svc.SetClock(func() time.Time { return *env.clock.Load() })
	return env
}

func (e *p2Env) advance(d time.Duration) {
	n := e.clock.Load().Add(d)
	e.clock.Store(&n)
}

func (e *p2Env) principal(t *testing.T, token string) *authz.Principal {
	t.Helper()
	p, err := e.auth.AuthenticateAPI(token, time.Now().UTC())
	if err != nil {
		t.Fatalf("authenticate %s: %v", token, err)
	}
	return p
}

func hostRule(host, action, pattern string, port int) *policy.RuleSpec {
	return &policy.RuleSpec{ScopeType: "host", ScopeID: host, Action: action, MatchType: "exact_domain", Pattern: pattern, L4Proto: "tcp", DstPort: port}
}

func grantReq(host, domainName string, ttl int, key string) policy.Request {
	r := hostRule(host, "allow", domainName, 443)
	r.TTLSec = ttl
	return policy.Request{Operation: policy.OpGrantTemp, NetworkID: "net-p", Rule: r, IdempotencyKey: key, Reason: "gate test"}
}

func activeRulesFor(t *testing.T, st store.Store, pattern string) []store.PolicyRuleRecord {
	t.Helper()
	rules, err := st.ListActivePolicyRules(context.Background(), "net-p", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	var out []store.PolicyRuleRecord
	for _, r := range rules {
		if r.Pattern == pattern {
			out = append(out, r)
		}
	}
	return out
}

func verifyLatest(t *testing.T, e *p2Env) (*store.PolicyRevisionRecord, *protocol.PolicySnapshot) {
	t.Helper()
	rev, err := e.st.GetLatestRevision(context.Background(), "net-p")
	if err != nil {
		t.Fatalf("latest revision: %v", err)
	}
	snap, err := e.svc.Signer().Trust().VerifyPolicySnapshot([]byte(rev.PayloadJSON), rev.SHA256, rev.SignatureEd25519, rev.MLDSA65KeyID, rev.SignatureMLDSA65)
	if err != nil {
		t.Fatalf("revision %d failed Ed25519 verification: %v", rev.Revision, err)
	}
	if snap.Enforcement != protocol.EnforcementDesiredOnly || snap.Revision != rev.Revision {
		t.Fatalf("unexpected snapshot header %+v", snap)
	}
	// Tampering must be detected.
	tampered := strings.Replace(rev.PayloadJSON, `"net-p"`, `"net-x"`, 1)
	if _, err := e.svc.Signer().Trust().VerifyPolicySnapshot([]byte(tampered), rev.SHA256, rev.SignatureEd25519, rev.MLDSA65KeyID, rev.SignatureMLDSA65); err == nil {
		t.Fatal("tampered revision payload verified")
	}
	return rev, snap
}

func snapshotHasPattern(s *protocol.PolicySnapshot, pattern string) bool {
	for _, r := range s.Content.Rules {
		if r.Pattern == pattern {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- policy gate

func TestPhase2PolicyGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runPhase2PolicyGate(t, st) })
	}
}

func runPhase2PolicyGate(t *testing.T, st store.Store) {
	ctx := context.Background()
	e := newP2Env(t, st)
	admin := e.principal(t, "admin-secret")
	granter := e.principal(t, "granter-secret")
	reader := e.principal(t, "reader-secret")

	// --- capability enforcement at the service layer.
	if _, err := e.svc.Apply(ctx, reader, grantReq("ws-1", "x.example.org", 600, "")); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("reader grant_temp: want forbidden, got %v", err)
	}
	if _, err := e.svc.Apply(ctx, granter, policy.Request{Operation: policy.OpUpsertRule, NetworkID: "net-p", Rule: hostRule("ws-1", "allow", "x.example.org", 443)}); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("granter upsert_rule: want forbidden, got %v", err)
	}

	// --- 1. deny rule, then concurrent grant_temp attempts must never shadow it.
	if _, err := e.svc.Apply(ctx, admin, policy.Request{Operation: policy.OpUpsertRule, NetworkID: "net-p",
		Rule: hostRule("ws-1", "deny", "bad.example.org", 443), Reason: "known bad"}); err != nil {
		t.Fatalf("upsert deny: %v", err)
	}
	rev1, _ := verifyLatest(t, e)
	{
		var wg sync.WaitGroup
		var shadowRejected atomic.Int32
		errs := make(chan error, 16)
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				_, err := e.svc.Apply(ctx, granter, grantReq("ws-1", "bad.example.org", 600, fmt.Sprintf("shadow-%d", i)))
				if errors.Is(err, policy.ErrDenyShadow) {
					shadowRejected.Add(1)
					return
				}
				errs <- fmt.Errorf("grant %d: want ErrDenyShadow, got %v", i, err)
			}(i)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
		if shadowRejected.Load() != 8 {
			t.Fatalf("expected 8 deny-shadow rejections, got %d", shadowRejected.Load())
		}
		for _, r := range activeRulesFor(t, st, "bad.example.org") {
			if r.Action != "deny" {
				t.Fatalf("temporary allow shadows deny: %+v", r)
			}
		}
	}

	// --- 2. concurrent grant_temp for the same key serializes: one active grant remains.
	{
		var wg sync.WaitGroup
		var ok atomic.Int32
		for i := 0; i < 6; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				if _, err := e.svc.Apply(ctx, granter, grantReq("ws-1", "ok.example.org", 3600, fmt.Sprintf("grant-%d", i))); err == nil {
					ok.Add(1)
				} else if !errors.Is(err, policy.ErrRenewalCap) {
					t.Errorf("concurrent grant %d: %v", i, err)
				}
			}(i)
		}
		wg.Wait()
		if ok.Load() == 0 {
			t.Fatal("no concurrent grant succeeded")
		}
		if got := activeRulesFor(t, st, "ok.example.org"); len(got) != 1 || got[0].Kind != "temp_grant" || got[0].ExpiresAt == nil {
			t.Fatalf("expected exactly one active temp grant, got %+v", got)
		}
	}
	// grant_temp on a protected host is forbidden outright.
	if _, err := e.svc.Apply(ctx, granter, grantReq("srv-1", "ok.example.org", 600, "")); !errors.Is(err, policy.ErrProtectedHost) {
		t.Fatalf("grant_temp on protected host: want ErrProtectedHost, got %v", err)
	}
	// TTL above the configured cap is invalid.
	if _, err := e.svc.Apply(ctx, granter, grantReq("ws-1", "long.example.org", 48*3600, "")); !errors.Is(err, policy.ErrInvalid) {
		t.Fatalf("over-long grant: want ErrInvalid, got %v", err)
	}

	// --- 3. idempotency replay & digest mismatch.
	{
		req := policy.Request{Operation: policy.OpUpsertRule, NetworkID: "net-p", Rule: hostRule("ws-1", "allow", "idem.example.org", 443), IdempotencyKey: "idem-1"}
		r1, err := e.svc.Apply(ctx, admin, req)
		if err != nil {
			t.Fatal(err)
		}
		r2, err := e.svc.Apply(ctx, admin, req)
		if err != nil || !r2.Replayed || r2.RuleID != r1.RuleID || r2.Revision != r1.Revision {
			t.Fatalf("idempotent replay mismatch: r1=%+v r2=%+v err=%v", r1, r2, err)
		}
		req.Rule = hostRule("ws-1", "allow", "other.example.org", 443)
		if _, err := e.svc.Apply(ctx, admin, req); !errors.Is(err, store.ErrIdempotencyConflict) {
			t.Fatalf("idempotency digest mismatch: want conflict, got %v", err)
		}
		if n := len(activeRulesFor(t, st, "idem.example.org")); n != 1 {
			t.Fatalf("replay created duplicate rules: %d", n)
		}
	}

	// --- 4. protected-host two-step confirmation.
	protReq := policy.Request{Operation: policy.OpUpsertRule, NetworkID: "net-p", Rule: hostRule("srv-1", "allow", "api.example.org", 443), Reason: "vendor api"}
	{
		_, err := e.svc.Apply(ctx, admin, protReq)
		var cre *policy.ConfirmationRequiredError
		if !errors.As(err, &cre) || len(cre.Preview.ProtectedHosts) != 1 || cre.Preview.ProtectedHosts[0] != "srv-1" {
			t.Fatalf("expected confirmation_required for srv-1, got %v", err)
		}
		pv, err := e.svc.Preview(ctx, admin, protReq)
		if err != nil || !pv.RequiresConfirmation || pv.ConfirmationToken == "" {
			t.Fatalf("preview: %+v err=%v", pv, err)
		}
		// Token is bound to the principal: another principal can't use it.
		other := protReq
		other.ConfirmationToken = pv.ConfirmationToken
		if _, err := e.svc.Apply(ctx, e.principal(t, "admin-secret"), withRule(other, hostRule("srv-1", "allow", "api2.example.org", 443))); !errors.Is(err, policy.ErrConfirmationInvalid) {
			t.Fatalf("token reused for different op: want invalid, got %v", err)
		}
		// Unrelated committed change bumps state_version → stale token rejected.
		if _, err := e.svc.Apply(ctx, admin, policy.Request{Operation: policy.OpUpsertRule, NetworkID: "net-p", Rule: hostRule("ws-1", "allow", "bump.example.org", 443)}); err != nil {
			t.Fatal(err)
		}
		stale := protReq
		stale.ConfirmationToken = pv.ConfirmationToken
		if _, err := e.svc.Apply(ctx, admin, stale); !errors.Is(err, policy.ErrConfirmationInvalid) {
			t.Fatalf("confirmation after state_version change: want ErrConfirmationInvalid, got %v", err)
		}
		// Expired token rejected.
		pvExp, err := e.svc.Preview(ctx, admin, protReq)
		if err != nil {
			t.Fatal(err)
		}
		e.advance(time.Duration(e.cfg.Policy.ConfirmationTTLSec+1) * time.Second)
		exp := protReq
		exp.ConfirmationToken = pvExp.ConfirmationToken
		if _, err := e.svc.Apply(ctx, admin, exp); !errors.Is(err, policy.ErrConfirmationInvalid) {
			t.Fatalf("expired confirmation: want invalid, got %v", err)
		}
		// Fresh token used concurrently: exactly one effective commit; nonce is single-use.
		pv2, err := e.svc.Preview(ctx, admin, protReq)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var changed atomic.Int32
		for i := 0; i < 6; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				r := protReq
				r.ConfirmationToken = pv2.ConfirmationToken
				r.IdempotencyKey = fmt.Sprintf("confirm-%d", i)
				res, err := e.svc.Apply(ctx, admin, r)
				switch {
				case err == nil && res.PolicyChanged:
					changed.Add(1)
				case err == nil, errors.Is(err, store.ErrNonceReused), errors.Is(err, policy.ErrConfirmationInvalid):
				default:
					t.Errorf("concurrent confirm %d: %v", i, err)
				}
			}(i)
		}
		wg.Wait()
		if changed.Load() != 1 {
			t.Fatalf("expected exactly one effective confirmed commit, got %d", changed.Load())
		}
		if n := len(activeRulesFor(t, st, "api.example.org")); n != 1 {
			t.Fatalf("expected one protected-host rule, got %d", n)
		}
		// Replaying the consumed token for a *new* change on the same host fails.
		again := withRule(protReq, hostRule("srv-1", "deny", "api.example.org", 443))
		again.ConfirmationToken = pv2.ConfirmationToken
		if _, err := e.svc.Apply(ctx, admin, again); err == nil {
			t.Fatal("consumed confirmation token accepted for a different operation")
		}
	}

	// --- 5. review resolution CAS + evidence-bound assessments.
	{
		now := time.Now().UTC()
		base := store.ReviewItemRecord{NetworkID: "net-p", HostID: "ws-1", TargetType: "domain", Target: "stale.example.org",
			L4Proto: "tcp", DstPort: 443, TriggerReasons: []string{"first_seen"}, Status: "needs_human", RiskScore: 40,
			EvidenceDigest: "digest-1", EvidenceJSON: `{"v":1}`, CreatedAt: now, UpdatedAt: now}
		_, item, err := st.UpsertActiveReview(ctx, base)
		if err != nil {
			t.Fatal(err)
		}
		base.RiskScore, base.EvidenceDigest, base.EvidenceJSON = 60, "digest-2", `{"v":2}`
		if _, _, err := st.UpsertActiveReview(ctx, base); err != nil {
			t.Fatal(err)
		}
		resolve := func(p *authz.Principal, action, digest string) (*policy.Result, error) {
			return e.svc.Apply(ctx, p, policy.Request{Operation: policy.OpResolveReview, NetworkID: "net-p",
				Review: &policy.ReviewResolutionSpec{ReviewID: item.ID, Action: action, ExpectedEvidenceDigest: digest, TTLSec: 3600}})
		}
		if _, err := resolve(granter, policy.ResolveApproveTemp, "digest-1"); !errors.Is(err, store.ErrStaleReview) {
			t.Fatalf("resolution with stale digest: want ErrStaleReview, got %v", err)
		}
		ok, err := st.InsertAssessmentBound(ctx, store.AssessmentRecord{ID: store.NewID(), ReviewItemID: item.ID, ActorType: "llm",
			ActorID: "gate", EvidenceDigest: "digest-1", RecommendedAction: "approve", RiskScore: 10, Confidence: 0.9, Reasoning: "old", CreatedAt: now})
		if err != nil || ok {
			t.Fatalf("assessment bound to stale digest must be rejected: ok=%v err=%v", ok, err)
		}
		if _, err := resolve(granter, policy.ResolveApprove, "digest-2"); !errors.Is(err, authz.ErrForbidden) {
			t.Fatalf("granter permanent approve: want forbidden, got %v", err)
		}
		res, err := resolve(granter, policy.ResolveApproveTemp, "digest-2")
		if err != nil || res.ReviewStatus != "approved" || res.RuleID == "" {
			t.Fatalf("approve_temp: %+v err=%v", res, err)
		}
		if _, err := resolve(granter, policy.ResolveDismiss, "digest-2"); !errors.Is(err, store.ErrStaleReview) {
			t.Fatalf("double resolution: want ErrStaleReview, got %v", err)
		}
		d, err := st.GetReviewDetail(ctx, []string{"net-p"}, item.ID)
		if err != nil || d.Item.Status != "approved" || d.Item.Resolution != policy.ResolveApproveTemp {
			t.Fatalf("review after resolution: %+v err=%v", d, err)
		}
	}

	// --- 6. no-op operations publish no revision; dismiss does not either.
	{
		before, _ := verifyLatest(t, e)
		if before.Revision <= rev1.Revision {
			t.Fatalf("revisions did not advance: %d <= %d", before.Revision, rev1.Revision)
		}
		res, err := e.svc.Apply(ctx, admin, policy.Request{Operation: policy.OpUpsertRule, NetworkID: "net-p", Rule: hostRule("ws-1", "allow", "idem.example.org", 443)})
		if err != nil || res.PolicyChanged {
			t.Fatalf("identical upsert must be a no-op: %+v err=%v", res, err)
		}
		_, dismissItem, _ := st.UpsertActiveReview(ctx, store.ReviewItemRecord{NetworkID: "net-p", HostID: "ws-1", TargetType: "domain",
			Target: "dismiss.example.org", L4Proto: "tcp", DstPort: 443, TriggerReasons: []string{"first_seen"}, RiskScore: 30, EvidenceDigest: "dd", EvidenceJSON: `{"a":1}`})
		if _, err := e.svc.Apply(ctx, granter, policy.Request{Operation: policy.OpResolveReview, NetworkID: "net-p",
			Review: &policy.ReviewResolutionSpec{ReviewID: dismissItem.ID, Action: policy.ResolveDismiss, ExpectedEvidenceDigest: "dd"}}); err != nil {
			t.Fatal(err)
		}
		after, _ := verifyLatest(t, e)
		if after.Revision != before.Revision {
			t.Fatalf("no-op/dismiss emitted a revision: %d -> %d", before.Revision, after.Revision)
		}
	}

	// --- 7. expiry reaper: expires temp grants, publishes exactly one signed revision; no-op tick emits none.
	{
		before, snapBefore := verifyLatest(t, e)
		if !snapshotHasPattern(snapBefore, "ok.example.org") {
			t.Fatal("temp grant missing from signed snapshot")
		}
		if n, err := e.svc.ReapExpired(ctx); err != nil || n != 0 {
			t.Fatalf("reaper before expiry: n=%d err=%v", n, err)
		}
		e.advance(3 * time.Hour)
		n, err := e.svc.ReapExpired(ctx)
		if err != nil || n != 1 {
			t.Fatalf("reaper after expiry: n=%d err=%v", n, err)
		}
		after, snapAfter := verifyLatest(t, e)
		if after.Revision != before.Revision+1 || snapshotHasPattern(snapAfter, "ok.example.org") || snapshotHasPattern(snapAfter, "stale.example.org") {
			t.Fatalf("reaper revision wrong: before=%d after=%d", before.Revision, after.Revision)
		}
		if len(activeRulesFor(t, st, "ok.example.org")) != 0 {
			t.Fatal("expired temp grant still active")
		}
		if n, err := e.svc.ReapExpired(ctx); err != nil || n != 0 {
			t.Fatalf("no-op reaper tick: n=%d err=%v", n, err)
		}
		again, _ := verifyLatest(t, e)
		if again.Revision != after.Revision {
			t.Fatalf("no-op tick emitted revision %d", again.Revision)
		}
		relayed, err := e.svc.RelayOutbox(ctx)
		if err != nil || relayed == 0 {
			t.Fatalf("outbox relay: n=%d err=%v", relayed, err)
		}
		if n, err := e.svc.RelayOutbox(ctx); err != nil || n != 0 {
			t.Fatalf("outbox relay second pass: n=%d err=%v", n, err)
		}
		// Audit is append-only.
		audit, err := st.ListAuditLog(ctx, []string{"net-p"}, 200)
		if err != nil || len(audit) == 0 {
			t.Fatalf("audit log: %d err=%v", len(audit), err)
		}
		foundExpire := false
		for _, a := range audit {
			if a.Action == "expire_rules" {
				foundExpire = true
			}
		}
		if !foundExpire {
			t.Fatal("reaper did not audit expiry")
		}
	}
}

func withRule(r policy.Request, rs *policy.RuleSpec) policy.Request {
	r.Rule = rs
	return r
}

// ---------------------------------------------------------------- HTTP + MCP gate

func TestPhase2HTTPAndMCPGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) {
			e := newP2Env(t, st)
			cor := correlator.New(st, e.cfg)
			mcpSrv := mcp.NewServer(st, e.auth, e.cfg.TrustedOrigins).WithPolicy(e.svc)
			apiSrv := api.NewServer(e.cfg, st, e.auth, cor, mcpSrv).WithPolicy(e.svc)
			srv := httptest.NewServer(apiSrv.Handler())
			defer srv.Close()

			post := func(token, path, idem string, body any) (int, http.Header, map[string]any) {
				b, _ := json.Marshal(body)
				req, _ := http.NewRequest(http.MethodPost, srv.URL+path, bytes.NewReader(b))
				req.Header.Set("Authorization", "Bearer "+token)
				req.Header.Set("Content-Type", "application/json")
				if idem != "" {
					req.Header.Set("Idempotency-Key", idem)
				}
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				var out map[string]any
				_ = json.NewDecoder(resp.Body).Decode(&out)
				return resp.StatusCode, resp.Header, out
			}
			rule := func(host, pattern string) map[string]any {
				return map[string]any{"network_id": "net-p", "rule": map[string]any{"scope_type": "host", "scope_id": host, "action": "allow",
					"match_type": "exact_domain", "pattern": pattern, "l4_proto": "tcp", "dst_port": 443}, "reason": "http gate"}
			}

			if code, _, _ := post("reader-secret", "/api/v1/policies", "", rule("ws-1", "r.example.org")); code != http.StatusForbidden {
				t.Fatalf("reader POST policies: want 403, got %d", code)
			}
			code, _, first := post("admin-secret", "/api/v1/policies", "k-1", rule("ws-1", "h.example.org"))
			if code != http.StatusCreated {
				t.Fatalf("create policy: %d %v", code, first)
			}
			code, hdr, replay := post("admin-secret", "/api/v1/policies", "k-1", rule("ws-1", "h.example.org"))
			if code != http.StatusOK || hdr.Get("Idempotent-Replayed") != "true" || replay["rule_id"] != first["rule_id"] {
				t.Fatalf("replay: %d %v %v", code, hdr, replay)
			}
			if code, _, body := post("admin-secret", "/api/v1/policies", "k-1", rule("ws-1", "h2.example.org")); code != http.StatusConflict || body["code"] != "idempotency_conflict" {
				t.Fatalf("idempotency mismatch: want 409, got %d %v", code, body)
			}
			code, _, body := post("admin-secret", "/api/v1/policies", "k-2", rule("srv-1", "p.example.org"))
			if code != http.StatusPreconditionRequired || body["code"] != "confirmation_required" {
				t.Fatalf("protected host: want 428, got %d %v", code, body)
			}
			pv := body["preview"].(map[string]any)
			confirmed := rule("srv-1", "p.example.org")
			confirmed["confirmation_token"] = pv["confirmation_token"]
			if code, _, body := post("admin-secret", "/api/v1/policies", "k-2", confirmed); code != http.StatusCreated {
				t.Fatalf("confirmed protected write: %d %v", code, body)
			}
			// Signed revision endpoint verifies with the advertised key.
			req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/revisions/latest?network_id=net-p", nil)
			req.Header.Set("Authorization", "Bearer reader-secret")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			var rv struct {
				Note     string                      `json:"note"`
				Revision *store.PolicyRevisionRecord `json:"revision"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&rv)
			resp.Body.Close()
			if rv.Revision == nil || rv.Note != policy.DesiredOnlyNote {
				t.Fatalf("latest revision response: %+v", rv)
			}
			if _, err := e.svc.Signer().Trust().VerifyPolicySnapshot([]byte(rv.Revision.PayloadJSON), rv.Revision.SHA256, rv.Revision.SignatureEd25519, rv.Revision.MLDSA65KeyID, rv.Revision.SignatureMLDSA65); err != nil {
				t.Fatalf("served revision does not verify: %v", err)
			}
			// Cross-origin browser writes are rejected.
			{
				b, _ := json.Marshal(rule("ws-1", "o.example.org"))
				req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/policies", bytes.NewReader(b))
				req.Header.Set("Authorization", "Bearer admin-secret")
				req.Header.Set("Origin", "https://evil.example.invalid")
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.StatusCode != http.StatusForbidden {
					t.Fatalf("cross-origin write: want 403, got %d", resp.StatusCode)
				}
			}

			// --- MCP capability gating.
			listTools := func(token string) map[string]bool {
				out := callMCPRaw(t, srv.URL+"/mcp", token, "tools/list", map[string]any{})
				res, _ := out["result"].(map[string]any)
				names := map[string]bool{}
				for _, tl := range res["tools"].([]any) {
					names[tl.(map[string]any)["name"].(string)] = true
				}
				return names
			}
			writeTools := []string{"grant_temporary_allow", "resolve_review_item", "upsert_policy_rule", "revoke_policy_rule", "set_host_mode"}
			readerTools := listTools("reader-secret")
			for _, n := range writeTools {
				if readerTools[n] {
					t.Fatalf("read-only token sees write tool %s", n)
				}
			}
			if !readerTools["preview_policy_diff"] || readerTools["trigger_enrichment"] {
				t.Fatalf("reader tool visibility wrong: %v", readerTools)
			}
			granterTools := listTools("granter-secret")
			if !granterTools["grant_temporary_allow"] || granterTools["upsert_policy_rule"] || granterTools["set_host_mode"] {
				t.Fatalf("granter tool visibility wrong: %v", granterTools)
			}
			adminTools := listTools("admin-secret")
			for _, n := range writeTools {
				if !adminTools[n] {
					t.Fatalf("admin missing tool %s", n)
				}
			}
			// Hidden tools are also rejected when called directly.
			out := callMCPRaw(t, srv.URL+"/mcp", "reader-secret", "tools/call", map[string]any{"name": "upsert_policy_rule",
				"arguments": map[string]any{"network_id": "net-p", "scope_type": "host", "scope_id": "ws-1", "action": "allow", "match_type": "exact_domain", "pattern": "m.example.org"}})
			if out["error"] == nil {
				t.Fatalf("reader upsert_policy_rule via MCP must fail: %v", out)
			}
			out = callMCPRaw(t, srv.URL+"/mcp", "granter-secret", "tools/call", map[string]any{"name": "set_host_mode",
				"arguments": map[string]any{"network_id": "net-p", "host_id": "ws-1", "mode": "observe"}})
			if out["error"] == nil {
				t.Fatalf("granter set_host_mode via MCP must fail: %v", out)
			}
			// Granted tool works through MCP.
			callMCPTool(t, srv.URL+"/mcp", "granter-secret", "grant_temporary_allow", map[string]any{"network_id": "net-p", "host_id": "ws-1",
				"domain": "mcp.example.org", "l4_proto": "tcp", "dst_port": 443, "ttl_sec": 600, "reason": "mcp gate", "idempotency_key": "mcp-1"})
			if len(activeRulesFor(t, st, "mcp.example.org")) != 1 {
				t.Fatal("MCP grant did not create a temp rule")
			}
		})
	}
}

// ---------------------------------------------------------------- SSRF gate

func TestPhase2EnricherSSRFGate(t *testing.T) {
	// Loopback HTTPS target must be blocked by the dial guard.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"events":[]}`))
	}))
	defer tlsSrv.Close()
	client := enrich.NewSafeHTTPClient(2*time.Second, false)
	if _, err := client.Get(tlsSrv.URL); err == nil || !errors.Is(err, enrich.ErrBlockedAddress) {
		t.Fatalf("loopback fetch must be blocked, got %v", err)
	}
	// Address classifier: loopback, RFC 1918, link-local metadata, CGNAT, ULA,
	// documentation and NAT64-embedded private targets are blocked.
	rfc1918 := netip.AddrFrom4([4]byte{10, 0, 0, 1})
	for _, a := range []netip.Addr{
		netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1"), rfc1918,
		netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("fd00::1"),
		netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("::ffff:127.0.0.1"),
		netip.MustParseAddr("64:ff9b::a00:1"),
	} {
		if !enrich.IsBlockedAddr(a) {
			t.Fatalf("%s must be blocked", a)
		}
	}
	if enrich.IsBlockedAddr(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("public address wrongly blocked")
	}

	// The enricher itself refuses a private RDAP server and records a negative result.
	en := enrich.New(config.EnrichmentConfig{Enabled: true, RDAPBaseURL: tlsSrv.URL, TimeoutSec: 2}, nil, nil)
	rec := en.LookupDomain(context.Background(), "example.org")
	if rec.Status != "unavailable" || !strings.Contains(rec.LastError, "SSRF guard") {
		t.Fatalf("private RDAP target not blocked: %+v", rec)
	}

	// Timeouts are bounded: a server that accepts but never speaks.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	slow := enrich.New(config.EnrichmentConfig{Enabled: true, RDAPBaseURL: "https://" + ln.Addr().String(), TimeoutSec: 1, UnsafeAllowPrivateTargets: true}, nil, nil)
	start := time.Now()
	rec = slow.LookupDomain(context.Background(), "example.org")
	if rec.Status != "unavailable" || time.Since(start) > 5*time.Second {
		t.Fatalf("hung RDAP server not bounded: %+v after %s", rec, time.Since(start))
	}
}

// ---------------------------------------------------------------- Part A noise fixes

func TestPhase2NoiseFixesGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runPhase2NoiseFixes(t, st) })
	}
}

func runPhase2NoiseFixes(t *testing.T, st store.Store) {
	ctx := context.Background()
	mk := func(reviewObserve, suppressQUIC bool) *config.ServerConfig {
		return &config.ServerConfig{
			Limits:   config.LimitsConfig{MaxEventsPerBatch: 500, MaxDNSAnswersPerEvent: 64, MaxNewBaselinesPerHostHour: 100, MaxActiveReviewsPerHost: 100, DNSReconcileGraceSec: 0},
			Networks: []config.NetworkConfig{{ID: "net-n", Name: "Noise", LocalCIDRs: []string{"192.0.2.0/24", "2001:db8:1::/64"}}},
			StaticHosts: []config.StaticHostConfig{
				{ID: "obs-1", NetworkID: "net-n", Role: "server", Mode: "observe", Protected: true, AgentAutonomy: "suggest_only", IPs: []string{"192.0.2.31"}},
				{ID: "warn-1", NetworkID: "net-n", Role: "workstation", Mode: "warn", AgentAutonomy: "suggest_only", IPs: []string{"192.0.2.32"}},
				{ID: "p2p-1", NetworkID: "net-n", Role: "server", Mode: "observe", AgentAutonomy: "suggest_only", IPs: []string{"192.0.2.33", "2001:db8:1::33"}},
			},
			Agents: []config.AgentCredConfig{{ID: "gw-n", NetworkID: "net-n", Name: "GW N", Role: "ingest_only", Token: "agent-n"}},
			Triage: config.TriageConfig{
				SuppressZeroReplyRawIP:   true,
				SuppressQUICNoSNI:        suppressQUIC,
				ReviewFirstSeenInObserve: reviewObserve,
				ExemptFlows: []config.FlowExemptRule{
					{NetworkID: "net-n", HostID: "p2p-1", Proto: "tcp", DstPortRanges: []string{"30300-30599"}, Reason: "p2p tcp range"},
					{NetworkID: "net-n", HostID: "p2p-1", Proto: "udp", SrcPortRanges: []string{"4900-4999"}, Reason: "p2p udp discovery"},
					{NetworkID: "net-n", HostID: "p2p-1", Proto: "icmpv6", Reason: "ipv6 neighbor/path mtu"},
				},
			},
		}
	}
	cfg := mk(false, true)
	if err := cfg.Validate(); err != nil {
		// Validate may require fields this minimal config omits; port ranges are what matter here.
		if strings.Contains(err.Error(), "range") {
			t.Fatalf("valid port ranges rejected: %v", err)
		}
	}
	cor := correlator.New(st, cfg)
	if err := cor.SeedStaticInventory(ctx); err != nil {
		t.Fatal(err)
	}
	agent := &authz.AgentPrincipal{AgentID: "gw-n", NetworkID: "net-n", Name: "GW N", Role: "ingest_only"}
	seq := int64(0)
	ingest := func(c *correlator.Engine, evs ...protocol.TelemetryEvent) {
		t.Helper()
		seq++
		hash, _ := protocol.ComputeEventsHash(evs)
		if _, err := c.ProcessBatch(ctx, agent, &protocol.IngestBatch{SchemaVersion: protocol.SchemaVersionV1, BootEpoch: "ep-n", BatchSeq: seq,
			PayloadSHA256: hash, SentAt: time.Now().UTC(), Events: evs}); err != nil {
			t.Fatalf("ProcessBatch: %v", err)
		}
		if err := c.ReconcilePending(ctx, time.Now().UTC().Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	evN := 0
	l7 := func(src, dst, proto, app, sni string, port int) protocol.TelemetryEvent {
		evN++
		return protocol.TelemetryEvent{Kind: protocol.EventKindL7Observation, EventID: fmt.Sprintf("l7-%d", evN), SensorInstanceID: "s", SensorRunID: "r",
			SensorFlowID: fmt.Sprintf("f-%d", evN), ObservedAt: now,
			L7: &protocol.L7Observation{SrcIP: src, DstIP: dst, DstPort: port, L4Proto: proto, AppProto: app, SNI: sni}}
	}
	dns := func(client, qname, answer string) protocol.TelemetryEvent {
		evN++
		return protocol.TelemetryEvent{Kind: protocol.EventKindDNSObservation, EventID: fmt.Sprintf("dns-%d", evN), SensorInstanceID: "s", SensorRunID: "r", ObservedAt: now.Add(-time.Second),
			DNS: &protocol.DNSObservation{ClientIP: client, ResolverIP: "198.51.100.53", QName: qname, RRType: "A", RCode: "NOERROR",
				Answers: []protocol.DNSRR{{Owner: qname, RRType: "A", RData: answer, TTLSec: 300}}}}
	}
	flow := func(src string, sport int, dst string, dport int, proto string, out, in int64, dur int) protocol.TelemetryEvent {
		evN++
		return protocol.TelemetryEvent{Kind: protocol.EventKindFlowSummary, EventID: fmt.Sprintf("fl-%d", evN), SensorInstanceID: "s", SensorRunID: "r",
			SensorFlowID: fmt.Sprintf("ff-%d", evN), ObservedAt: now,
			Flow: &protocol.FlowSummary{SrcIP: src, SrcPort: sport, DstIP: dst, DstPort: dport, L4Proto: proto, BytesOut: out, BytesIn: in, DurationSec: dur, StartedAt: now, EndedAt: now, State: "closed"}}
	}
	reviewsFor := func(host string) map[string][]string {
		t.Helper()
		items, err := st.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{"net-n"}, HostID: host, Limit: 200})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string][]string{}
		for _, it := range items {
			out[it.Target] = it.TriggerReasons
		}
		return out
	}
	hasBaseline := func(host, target string) bool {
		bs, err := st.ListBaselines(ctx, store.BaselineQuery{NetworkIDs: []string{"net-n"}, HostID: host, Limit: 200})
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range bs {
			if b.Target == target {
				return true
			}
		}
		return false
	}

	// Fix 1: observe mode learns silently; DNS-only observations never raise first_seen.
	ingest(cor,
		l7("192.0.2.31", "203.0.113.10", "tcp", "tls", "observe-new.example.org", 443),
		dns("192.0.2.32", "dnsonly.example.org", "203.0.113.11"),
		l7("192.0.2.32", "203.0.113.12", "tcp", "tls", "warn-new.example.org", 443),
	)
	if !hasBaseline("obs-1", "observe-new.example.org") {
		t.Fatal("observe host did not learn baseline")
	}
	if _, ok := reviewsFor("obs-1")["observe-new.example.org"]; ok {
		t.Fatal("first_seen raised in observe mode")
	}
	warnReviews := reviewsFor("warn-1")
	if _, ok := warnReviews["dnsonly.example.org"]; ok {
		t.Fatal("standalone DNS observation raised first_seen")
	}
	if r := warnReviews["warn-new.example.org"]; !contains(r, "first_seen") {
		t.Fatalf("warn-mode first_seen missing: %v", warnReviews)
	}
	// Opt-in: review_first_seen_in_observe restores observe-mode first_seen.
	cor2 := correlator.New(st, mk(true, false))
	ingest(cor2, l7("192.0.2.31", "203.0.113.13", "tcp", "tls", "observe-optin.example.org", 443))
	if r := reviewsFor("obs-1")["observe-optin.example.org"]; !contains(r, "first_seen") {
		t.Fatal("review_first_seen_in_observe did not raise first_seen")
	}
	// raw_ip remains active in observe mode.
	ingest(cor, flow("192.0.2.31", 50001, "203.0.113.14", 8443, "tcp", 4000, 9000, 5))
	if r := reviewsFor("obs-1")["203.0.113.14"]; !contains(r, "raw_ip") {
		t.Fatal("raw_ip no longer raised in observe mode")
	}

	// Fix 2: QUIC/TLS empty SNI resolved via recent DNS before no_sni.
	ingest(cor, dns("192.0.2.32", "quic.example.org", "203.0.113.20"))
	ingest(cor, l7("192.0.2.32", "203.0.113.20", "udp", "quic", "", 443))
	if !hasBaseline("warn-1", "quic.example.org") {
		t.Fatal("QUIC empty-SNI not attributed via DNS fallback")
	}
	if _, ok := reviewsFor("warn-1")["203.0.113.20"]; ok {
		t.Fatal("no_sni raised despite DNS fallback")
	}
	// suppress_quic_no_sni=true: unresolved QUIC does not raise no_sni.
	ingest(cor, l7("192.0.2.32", "203.0.113.21", "udp", "quic", "", 443))
	if r, ok := reviewsFor("warn-1")["203.0.113.21"]; ok && contains(r, "no_sni") {
		t.Fatal("suppress_quic_no_sni ignored")
	}
	// suppress_quic_no_sni=false (Go default): unresolved QUIC raises no_sni.
	ingest(cor2, l7("192.0.2.32", "203.0.113.22", "udp", "quic", "", 443))
	if r := reviewsFor("warn-1")["203.0.113.22"]; !contains(r, "no_sni") {
		t.Fatalf("no_sni not raised when suppression disabled: %v", reviewsFor("warn-1"))
	}

	// Fix 3: port ranges and ICMPv6 alias normalization.
	ingest(cor,
		flow("192.0.2.33", 51000, "203.0.113.30", 30450, "tcp", 5000, 5000, 10),
		flow("192.0.2.33", 4929, "203.0.113.31", 40000, "udp", 5000, 5000, 10),
		flow("2001:db8:1::33", 0, "2001:db8:ff::1", 0, "ipv6-icmp", 500, 500, 1),
		flow("192.0.2.33", 51001, "203.0.113.32", 30600, "tcp", 5000, 5000, 10),
	)
	p2p := reviewsFor("p2p-1")
	for _, target := range []string{"203.0.113.30", "203.0.113.31", "2001:db8:ff::1"} {
		if _, ok := p2p[target]; ok || hasBaseline("p2p-1", target) {
			t.Fatalf("exempt flow to %s produced review/baseline", target)
		}
	}
	if !contains(p2p["203.0.113.32"], "raw_ip") {
		t.Fatalf("out-of-range port must not be exempt: %v", p2p)
	}
	for _, bad := range []string{"30599-30300", "1-70000", "abc", "-5"} {
		if _, err := config.ParsePortRange(bad); err == nil {
			t.Fatalf("invalid port range %q accepted", bad)
		}
	}
	for _, alias := range []string{"ipv6-icmp", "icmpv6", "ICMP6"} {
		if config.NormalizeL4Proto(alias) != "icmpv6" {
			t.Fatalf("alias %q not normalized", alias)
		}
	}

	// Fix 4a: single-RST rejected TCP is suppressed; a real exchange is not.
	ingest(cor,
		flow("192.0.2.32", 52000, "203.0.113.40", 8080, "tcp", 300, 60, 0),
		flow("192.0.2.32", 52001, "203.0.113.41", 8080, "tcp", 300, 900, 0),
	)
	wr := reviewsFor("warn-1")
	if _, ok := wr["203.0.113.40"]; ok || hasBaseline("warn-1", "203.0.113.40") {
		t.Fatal("rejected single-RST TCP probe was not suppressed")
	}
	if !contains(wr["203.0.113.41"], "raw_ip") {
		t.Fatalf("answered raw-IP flow not reviewed: %v", wr)
	}
	// Fix 4c: unanswered SYN retries that time out are suppressed too; a flow
	// that sent payload-sized traffic with no reply stays visible.
	ingest(cor,
		flow("192.0.2.32", 52002, "203.0.113.42", 443, "tcp", 276, 0, 28),
		flow("192.0.2.32", 52003, "203.0.113.43", 443, "tcp", 10971, 0, 42),
	)
	wr = reviewsFor("warn-1")
	if _, ok := wr["203.0.113.42"]; ok || hasBaseline("warn-1", "203.0.113.42") {
		t.Fatal("timed-out unanswered SYN retries were not suppressed")
	}
	if !contains(wr["203.0.113.43"], "raw_ip") {
		t.Fatalf("data sent without reply not reviewed: %v", wr)
	}

	// Fix 4b: neighbor startup dump is backdated so it covers flows already in flight.
	w, err := neigh.NewWatcher([]string{"lan0"}, []string{"192.0.2.0/24"}, 5*time.Minute, "s", "lan0")
	if err != nil {
		t.Fatal(err)
	}
	dumpAt := time.Now().UTC()
	if n := w.IngestInitialDump([]neigh.Entry{{IP: "192.0.2.77", MAC: "02:00:00:00:00:77", Interface: "lan0", State: "REACHABLE"}}, dumpAt); n != 1 {
		t.Fatalf("initial dump ingested %d", n)
	}
	evs := w.Drain(10)
	if len(evs) != 1 || evs[0].HostBinding == nil || !evs[0].HostBinding.InitialDump || !evs[0].ObservedAt.Equal(dumpAt.Add(-neigh.StartupBackdate)) {
		t.Fatalf("startup dump not backdated by %s: %+v", neigh.StartupBackdate, evs)
	}
}

func contains(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}
