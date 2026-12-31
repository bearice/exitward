package integration_test

// Regression tests for the issue #9 audit findings (one per High / Medium
// finding), run against SQLite and, when EXITWARD_TEST_PG_DSN is set,
// PostgreSQL.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/api"
	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/mcp"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

func eachStore(t *testing.T, fn func(t *testing.T, st store.Store)) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { fn(t, st) })
	}
}

func mustT(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// applyConfirmed runs req, completing a protected-host confirmation if asked.
func applyConfirmed(t *testing.T, e *invEnv, p *authz.Principal, req policy.Request) *policy.Result {
	t.Helper()
	res, err := e.svc.Apply(context.Background(), p, req)
	var cre *policy.ConfirmationRequiredError
	if errors.As(err, &cre) {
		req.ConfirmationToken = cre.Preview.ConfirmationToken
		res, err = e.svc.Apply(context.Background(), p, req)
	}
	if err != nil {
		t.Fatalf("%s: %v", req.Operation, err)
	}
	return res
}

func mergeOp(source, target string) policy.Request {
	return policy.Request{Operation: policy.OpMergeHost, NetworkID: invNet, Merge: &policy.HostMergeSpec{SourceHostID: source, TargetHostID: target}, Reason: "regression"}
}

// High #1: an unconfigured MAC can never displace a static_inventory binding
// or a protected / claimed host's open binding; provisional unknown-* still
// hands off to mac-* hosts.
func TestReviewStaticBindingPrecedence(t *testing.T) {
	eachStore(t, func(t *testing.T, st store.Store) {
		ctx := context.Background()
		e := newInvEnv(t, st)
		admin := e.principal(t, "admin-secret")
		t0 := time.Now().UTC().Truncate(time.Second)

		// Static ws-1 (192.0.2.21) and protected srv-1 (192.0.2.22).
		e.ingest(t, bindingEv(t0, "192.0.2.21", "02:00:5e:10:00:91", "spoof", false),
			bindingEv(t0, "192.0.2.22", "02:00:5e:10:00:92", "", false))
		if got := resolveID(t, st, "192.0.2.21", t0.Add(time.Second)); got != "ws-1" {
			t.Fatalf("static binding displaced by unconfigured MAC: %q", got)
		}
		if got := resolveID(t, st, "192.0.2.22", t0.Add(time.Second)); got != "srv-1" {
			t.Fatalf("protected static binding displaced: %q", got)
		}
		// Direct store call reports the refusal as an overlap-class error.
		mac := correlator.MACHostID("02:00:5e:10:00:91")
		if err := st.BindHostAddress(ctx, store.AddressBinding{NetworkID: invNet, IP: "192.0.2.21", HostID: mac, Source: "observed", ValidFrom: t0.Add(time.Minute), SupersedeProvisional: true}); !errors.Is(err, store.ErrBindingPrecedence) || !errors.Is(err, store.ErrOverlapBinding) {
			t.Fatalf("want ErrBindingPrecedence, got %v", err)
		}

		// A claimed (operator-named) mac-* host is not displaced by another auto mac-*.
		e.ingest(t, bindingEv(t0, "192.0.2.50", "02:00:5e:10:00:a1", "", false))
		claimed := correlator.MACHostID("02:00:5e:10:00:a1")
		name := "Claimed laptop"
		applyConfirmed(t, e, admin, policy.Request{Operation: policy.OpUpdateHost, NetworkID: invNet, Profile: &policy.HostProfileSpec{HostID: claimed, DisplayName: &name}})
		e.ingest(t, bindingEv(t0.Add(time.Minute), "192.0.2.50", "02:00:5e:10:00:a2", "", false))
		if got := resolveID(t, st, "192.0.2.50", t0.Add(2*time.Minute)); got != claimed {
			t.Fatalf("claimed mac host displaced by auto mac host: %q", got)
		}

		// Positive control: a provisional unknown-* is superseded by a MAC binding.
		e.ingest(t, l7Ev(t0, "192.0.2.51", "cold.example.org"))
		if got := resolveID(t, st, "192.0.2.51", t0); got != "unknown-192_0_2_51" {
			t.Fatalf("expected provisional host, got %q", got)
		}
		e.ingest(t, bindingEv(t0.Add(time.Minute), "192.0.2.51", "02:00:5e:10:00:a3", "", false))
		if got := resolveID(t, st, "192.0.2.51", t0.Add(2*time.Minute)); got != correlator.MACHostID("02:00:5e:10:00:a3") {
			t.Fatalf("mac binding did not supersede provisional: %q", got)
		}
	})
}

// High #1: a merged mac-* device's MAC keeps resolving to the merge target
// instead of resurrecting the mac-* host.
func TestReviewMergedMACAliasReuse(t *testing.T) {
	eachStore(t, func(t *testing.T, st store.Store) {
		ctx := context.Background()
		e := newInvEnv(t, st)
		admin := e.principal(t, "admin-secret")
		t0 := time.Now().UTC().Truncate(time.Second)
		const devMAC = "02:00:5e:10:00:b1"
		src := correlator.MACHostID(devMAC)
		e.ingest(t, bindingEv(t0, "192.0.2.60", devMAC, "", false))
		res := applyConfirmed(t, e, admin, mergeOp(src, "ws-1"))
		if res.Merge == nil || res.Merge.AliasesRecorded < 1 {
			t.Fatalf("merge recorded no MAC alias: %+v", res.Merge)
		}
		if id, err := st.LookupMACAlias(ctx, invNet, devMAC); err != nil || id != "ws-1" {
			t.Fatalf("alias lookup: %q %v", id, err)
		}
		e.ingest(t, bindingEv(t0.Add(time.Minute), "192.0.2.61", devMAC, "renamed", false))
		if got := resolveID(t, st, "192.0.2.61", t0.Add(2*time.Minute)); got != "ws-1" {
			t.Fatalf("re-observed merged MAC bound to %q, want ws-1", got)
		}
		if _, err := st.GetHost(ctx, invNet, src); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("merged mac host resurrected: %v", err)
		}
		// Late writers holding the stale id are redirected through host_merges.
		_, err := st.UpsertBaseline(ctx, store.BaselineRecord{NetworkID: invNet, HostID: src, TargetType: "domain", Target: "late.example.org",
			L4Proto: "tcp", DstPort: 443, FirstSeen: t0, LastSeen: t0})
		mustT(t, err)
		if got := baselineHosts(t, st, "late.example.org"); len(got) != 1 || got[0] != "ws-1" {
			t.Fatalf("late baseline owner %v, want [ws-1]", got)
		}
		if cur, err := st.CurrentHost(ctx, invNet, src); err != nil || cur.ID != "ws-1" {
			t.Fatalf("CurrentHost(%s) = %+v %v", src, cur, err)
		}
	})
}

// High #2: approvals prepared against a pre-merge review (moved or folded)
// are refused as stale.
func TestReviewStaleApprovalAfterMerge(t *testing.T) {
	eachStore(t, func(t *testing.T, st store.Store) {
		ctx := context.Background()
		e := newInvEnv(t, st)
		admin := e.principal(t, "admin-secret")
		src := "mac-02005e1000c1"
		_, err := st.EnsureObservedHost(ctx, store.HostRecord{ID: src, NetworkID: invNet})
		mustT(t, err)
		rev := func(host, target string) *store.ReviewItemRecord {
			_, item, err := st.UpsertActiveReview(ctx, store.ReviewItemRecord{NetworkID: invNet, HostID: host, TargetType: "domain", Target: target,
				L4Proto: "tcp", DstPort: 443, TriggerReasons: []string{"first_seen"}, RiskScore: 40, EvidenceDigest: "dg-" + host + target, EvidenceJSON: `{"host":"` + host + `"}`})
			mustT(t, err)
			return item
		}
		moved := rev(src, "moved.example.org")
		tgt := rev("ws-1", "both.example.org")
		rev(src, "both.example.org")
		applyConfirmed(t, e, admin, mergeOp(src, "ws-1"))

		dismiss := func(item *store.ReviewItemRecord) error {
			_, err := e.svc.Apply(ctx, admin, policy.Request{Operation: policy.OpResolveReview, NetworkID: invNet, Review: &policy.ReviewResolutionSpec{
				ReviewID: item.ID, Action: policy.ResolveDismiss, ExpectedVersion: item.Version, ExpectedEvidenceDigest: item.EvidenceDigest}})
			return err
		}
		for name, item := range map[string]*store.ReviewItemRecord{"moved": moved, "folded": tgt} {
			if err := dismiss(item); !errors.Is(err, store.ErrStaleReview) {
				t.Fatalf("%s review: stale approval accepted, got %v", name, err)
			}
			// Digest-only CAS (no version) must also refuse: the evidence
			// digest is re-bound to the target host.
			digestOnly := *item
			digestOnly.Version = 0
			if err := dismiss(&digestOnly); !errors.Is(err, store.ErrStaleReview) {
				t.Fatalf("%s review: stale digest-only approval accepted, got %v", name, err)
			}
			fresh, err := st.GetReviewDetail(ctx, []string{invNet}, item.ID)
			mustT(t, err)
			if fresh.Item.HostID != "ws-1" || fresh.Item.Version <= item.Version || fresh.Item.EvidenceDigest == item.EvidenceDigest {
				t.Fatalf("%s review not re-bound: %+v", name, fresh.Item)
			}
			if err := dismiss(&fresh.Item); err != nil {
				t.Fatalf("%s review with fresh CAS: %v", name, err)
			}
		}
	})
}

// High #3: merge enforces the capabilities of the rules it moves and always
// confirms a protected target, disclosing moved rule counts.
func TestReviewMergeRuleCapabilities(t *testing.T) {
	eachStore(t, func(t *testing.T, st store.Store) {
		ctx := context.Background()
		e := newInvEnv(t, st)
		admin, root, modeOnly := e.principal(t, "admin-secret"), e.principal(t, "root-secret"), e.principal(t, "mode-secret")
		mk := func(id string) {
			_, err := st.EnsureObservedHost(ctx, store.HostRecord{ID: id, NetworkID: invNet})
			mustT(t, err)
		}
		rule := func(p *authz.Principal, op, host, action, pattern string, ttl int) {
			applyConfirmed(t, e, p, policy.Request{Operation: op, NetworkID: invNet, Rule: &policy.RuleSpec{ScopeType: "host", ScopeID: host, Action: action,
				MatchType: "exact_domain", Pattern: pattern, L4Proto: "tcp", DstPort: 443, TTLSec: ttl}})
		}

		// Permanent rule: mode_admin alone may not move it.
		perm := "mac-02005e1000d1"
		mk(perm)
		rule(admin, policy.OpUpsertRule, perm, "deny", "perm.example.org", 0)
		if _, err := e.svc.Apply(ctx, modeOnly, mergeOp(perm, "ws-1")); !errors.Is(err, authz.ErrForbidden) {
			t.Fatalf("mode_admin moved a permanent rule: %v", err)
		}
		pv, err := e.svc.Preview(ctx, modeOnly, mergeOp(perm, "ws-1"))
		if err != nil || pv.MovedRules != 1 {
			t.Fatalf("preview must disclose moved rules: %+v %v", pv, err)
		}
		if res := applyConfirmed(t, e, admin, mergeOp(perm, "ws-1")); res.MovedRules != 1 || res.Merge.RulesReassigned != 1 {
			t.Fatalf("permanent merge result %+v", res)
		}

		// override_allow: needs override_deny in addition to policy_admin.
		ov := "mac-02005e1000d2"
		mk(ov)
		rule(root, policy.OpUpsertRule, ov, "override_allow", "ov.example.org", 0)
		if _, err := e.svc.Apply(ctx, admin, mergeOp(ov, "ws-1")); !errors.Is(err, authz.ErrForbidden) {
			t.Fatalf("override_allow moved without override_deny: %v", err)
		}
		applyConfirmed(t, e, root, mergeOp(ov, "ws-1"))

		// temp_grant: re-checked against the target's mandatory denies.
		tg := "mac-02005e1000d3"
		mk(tg)
		rule(admin, policy.OpGrantTemp, tg, "allow", "shadow.example.org", 600)
		rule(admin, policy.OpUpsertRule, "edge", "deny", "shadow.example.org", 0)
		if _, err := e.svc.Apply(ctx, admin, mergeOp(tg, "edge")); !errors.Is(err, policy.ErrDenyShadow) {
			t.Fatalf("temp grant moved under a target deny: %v", err)
		}
		if _, err := e.svc.Apply(ctx, modeOnly, mergeOp(tg, "ws-1")); !errors.Is(err, authz.ErrForbidden) {
			t.Fatalf("mode_admin moved a temp grant: %v", err)
		}
		if _, err := e.svc.Apply(ctx, admin, mergeOp(tg, "srv-1")); !errors.Is(err, policy.ErrProtectedHost) {
			t.Fatalf("temp grant onto protected target: %v", err)
		}

		// Protected target always needs confirmation, even rule-free.
		free := "mac-02005e1000d4"
		mk(free)
		_, err = e.svc.Apply(ctx, modeOnly, mergeOp(free, "srv-1"))
		var cre *policy.ConfirmationRequiredError
		if !errors.As(err, &cre) || len(cre.Preview.ProtectedHosts) != 1 || cre.Preview.ProtectedHosts[0] != "srv-1" {
			t.Fatalf("rule-free merge into protected target must require confirmation, got %v", err)
		}
		req := mergeOp(free, "srv-1")
		req.ConfirmationToken = cre.Preview.ConfirmationToken
		if _, err := e.svc.Apply(ctx, modeOnly, req); err != nil {
			t.Fatalf("confirmed protected merge: %v", err)
		}
	})
}

// High #4: delayed-DNS reconciliation re-resolves a flow owner merged away
// while the flow was buffered.
func TestReviewReconcilePendingAfterMerge(t *testing.T) {
	eachStore(t, func(t *testing.T, st store.Store) {
		ctx := context.Background()
		e := newInvEnv(t, st)
		e.cfg.Limits.DNSReconcileGraceSec = 60
		e.cor = correlator.New(st, e.cfg)
		admin := e.principal(t, "admin-secret")
		now := time.Now().UTC()
		e.ingest(t, protocol.TelemetryEvent{Kind: protocol.EventKindFlowSummary, ObservedAt: now, SensorRunID: "r1", SensorFlowID: "pend-1",
			Flow: &protocol.FlowSummary{SrcIP: "192.0.2.77", SrcPort: 41000, DstIP: "203.0.113.77", DstPort: 8443, L4Proto: "tcp",
				BytesOut: 4000, BytesIn: 9000, DurationSec: 5, StartedAt: now, EndedAt: now, State: "closed"}})
		src := "unknown-192_0_2_77"
		if _, err := st.GetHost(ctx, invNet, src); err != nil {
			t.Fatalf("provisional host not created: %v", err)
		}
		if got := baselineHosts(t, st, "203.0.113.77"); len(got) != 0 {
			t.Fatalf("flow should be buffered, baselines %v", got)
		}
		applyConfirmed(t, e, admin, mergeOp(src, "ws-1"))
		// Late DNS for the buffered flow arrives after the merge and is
		// recorded on the surviving host; reconciliation must find it there.
		e.ingest(t, protocol.TelemetryEvent{Kind: protocol.EventKindDNSObservation, ObservedAt: now.Add(time.Second),
			DNS: &protocol.DNSObservation{ClientIP: "192.0.2.77", QName: "late-dns.example.org", RRType: "A",
				Answers: []protocol.DNSRR{{RRType: "A", RData: "203.0.113.77", TTLSec: 300}}}})
		mustT(t, e.cor.ReconcilePending(ctx, now.Add(2*time.Minute)))
		bs, err := st.ListBaselines(ctx, store.BaselineQuery{NetworkIDs: []string{invNet}, Search: "late-dns.example.org", Limit: 50})
		mustT(t, err)
		var flowBase []string
		for _, b := range bs {
			if b.DstPort == 8443 {
				flowBase = append(flowBase, b.HostID)
			}
		}
		if len(flowBase) != 1 || flowBase[0] != "ws-1" {
			t.Fatalf("reconciled tcp/8443 domain baseline owners %v, want [ws-1] (all: %+v)", flowBase, bs)
		}
		if _, err := st.GetHost(ctx, invNet, src); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("merged host resurrected by reconciliation: %v", err)
		}
	})
}

// High #5: orphan GC never collects protected / posture-locked / claimed
// unknown-* hosts; on PostgreSQL it skips hosts locked by in-flight writers.
func TestReviewOrphanGCExclusionsAndRace(t *testing.T) {
	eachStore(t, func(t *testing.T, st store.Store) {
		ctx := context.Background()
		e := newInvEnv(t, st)
		admin := e.principal(t, "admin-secret")
		now := time.Now().UTC().Truncate(time.Second)
		old := now.AddDate(0, 0, -30)
		for _, id := range []string{"unknown-gc-prot", "unknown-gc-locked", "unknown-gc-claimed", "unknown-gc-plain", "unknown-gc-busy"} {
			_, err := st.EnsureObservedHost(ctx, store.HostRecord{ID: id, NetworkID: invNet, CreatedAt: old, UpdatedAt: old})
			mustT(t, err)
		}
		yes := true
		applyConfirmed(t, e, admin, policy.Request{Operation: policy.OpSetHostMode, NetworkID: invNet, Host: &policy.HostPostureSpec{HostID: "unknown-gc-prot", Protected: &yes}})
		applyConfirmed(t, e, admin, policy.Request{Operation: policy.OpSetHostMode, NetworkID: invNet, Host: &policy.HostPostureSpec{HostID: "unknown-gc-locked", Mode: "warn"}})
		name := "Claimed"
		applyConfirmed(t, e, admin, policy.Request{Operation: policy.OpUpdateHost, NetworkID: invNet, Profile: &policy.HostProfileSpec{HostID: "unknown-gc-claimed", DisplayName: &name}})
		// Age the edited rows again so only the exclusions protect them.
		mustT(t, st.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
			for _, id := range []string{"unknown-gc-prot", "unknown-gc-locked", "unknown-gc-claimed"} {
				h, err := tx.GetHost(ctx, invNet, id)
				if err != nil {
					return err
				}
				if err := tx.SetHostPosture(ctx, invNet, id, h.Mode, h.Protected, h.AgentAutonomy, h.L7Inspect, old); err != nil {
					return err
				}
			}
			return nil
		}))

		busyHeld := make(chan struct{})
		release := make(chan struct{})
		var wg sync.WaitGroup
		if st.Driver() == "postgres" {
			// An in-flight policy transaction key-shares every host row of the
			// network (as evidence writers do for their host); GC must skip it.
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = st.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
					if _, err := tx.ListHosts(ctx, invNet); err != nil {
						return err
					}
					close(busyHeld)
					<-release
					return nil
				})
			}()
			<-busyHeld
		}
		stats, err := st.PruneRetention(ctx, config.RetentionConfig{FlowDays: 14}, 0, now)
		close(release)
		wg.Wait()
		mustT(t, err)
		wantGone := []string{"unknown-gc-plain", "unknown-gc-busy"}
		if st.Driver() == "postgres" {
			if stats.OrphanHostsDeleted != 0 {
				t.Fatalf("GC deleted %d key-share-locked hosts", stats.OrphanHostsDeleted)
			}
			stats, err = st.PruneRetention(ctx, config.RetentionConfig{FlowDays: 14}, 0, now)
			mustT(t, err)
		}
		if stats.OrphanHostsDeleted != int64(len(wantGone)) {
			t.Fatalf("GC deleted %d, want %d", stats.OrphanHostsDeleted, len(wantGone))
		}
		for _, id := range wantGone {
			if _, err := st.GetHost(ctx, invNet, id); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("%s should be collected: %v", id, err)
			}
		}
		for _, id := range []string{"unknown-gc-prot", "unknown-gc-locked", "unknown-gc-claimed"} {
			if _, err := st.GetHost(ctx, invNet, id); err != nil {
				t.Fatalf("%s must never be collected: %v", id, err)
			}
		}
	})
}

// High #6: a binding rejected for overlap inside an outer batch transaction
// leaves provisional history untouched.
func TestReviewRejectedBackdatePreservesHistory(t *testing.T) {
	eachStore(t, func(t *testing.T, st store.Store) {
		ctx := context.Background()
		t0 := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
		prov := "unknown-192_0_2_90"
		mac := "mac-02005e1000e1"
		for _, id := range []string{prov, mac, "mac-02005e1000e2"} {
			_, err := st.EnsureObservedHost(ctx, store.HostRecord{ID: id, NetworkID: invNet})
			mustT(t, err)
		}
		// Closed non-provisional history [t0-10m, t0+10m) and an open
		// provisional binding from t0+20m.
		closedTo := t0.Add(10 * time.Minute)
		mustT(t, st.BindHostAddress(ctx, store.AddressBinding{NetworkID: invNet, IP: "192.0.2.90", HostID: "mac-02005e1000e2", Source: "observed", ValidFrom: t0.Add(-10 * time.Minute), ValidTo: &closedTo}))
		mustT(t, st.BindHostAddress(ctx, store.AddressBinding{NetworkID: invNet, IP: "192.0.2.90", HostID: prov, Source: "observed", ValidFrom: t0.Add(20 * time.Minute)}))
		var bindErr error
		mustT(t, st.WithBatchTx(ctx, func(txCtx context.Context) error {
			// Backdated to t0: would delete the provisional binding, then
			// fail the overlap check against the closed history.
			bindErr = st.BindHostAddress(txCtx, store.AddressBinding{NetworkID: invNet, IP: "192.0.2.90", HostID: mac, Source: "observed", ValidFrom: t0, SupersedeProvisional: true})
			return nil // the ingest pipeline swallows ErrOverlapBinding
		}))
		if !errors.Is(bindErr, store.ErrOverlapBinding) {
			t.Fatalf("want ErrOverlapBinding, got %v", bindErr)
		}
		if got := resolveID(t, st, "192.0.2.90", t0.Add(30*time.Minute)); got != prov {
			t.Fatalf("provisional history lost after rejected binding: %q", got)
		}
		if got := resolveID(t, st, "192.0.2.90", t0); got != "mac-02005e1000e2" {
			t.Fatalf("closed history changed: %q", got)
		}
	})
}

// Medium: an exact non-provisional binding beats cidr_map, which beats a
// stale provisional unknown-* binding (flows and external signals).
func TestReviewCIDRMapBeatsStaleUnknown(t *testing.T) {
	eachStore(t, func(t *testing.T, st store.Store) {
		ctx := context.Background()
		e := newInvEnv(t, st)
		t0 := time.Now().UTC().Truncate(time.Second)
		stale := "unknown-198_51_100_5"
		_, err := st.EnsureObservedHost(ctx, store.HostRecord{ID: stale, NetworkID: invNet})
		mustT(t, err)
		mustT(t, st.BindHostAddress(ctx, store.AddressBinding{NetworkID: invNet, IP: "198.51.100.5", HostID: stale, Source: "observed", ValidFrom: t0.Add(-time.Hour)}))
		e.ingest(t, l7Ev(t0, "198.51.100.5", "pool.example.org"),
			l7Ev(t0, "198.51.100.130", "edge.example.org"), // exact static binding inside pods-narrow
			protocol.TelemetryEvent{Kind: protocol.EventKindExternalSignal, ObservedAt: t0, EventID: "sig-cidr",
				Signal: &protocol.ExternalSignal{Source: "suricata", SignalType: "ids_alert", SrcIP: "198.51.100.5", DstIP: "203.0.113.9", DstPort: 443,
					L4Proto: "tcp", Indicator: "203.0.113.9", Severity: "high", SignatureOrScenario: "regression"}})
		if got := baselineHosts(t, st, "pool.example.org"); len(got) != 1 || got[0] != "pods-wide" {
			t.Fatalf("pool flow owner %v, want [pods-wide]", got)
		}
		if got := baselineHosts(t, st, "edge.example.org"); len(got) != 1 || got[0] != "edge" {
			t.Fatalf("exact binding owner %v, want [edge]", got)
		}
		sigs, err := st.ListExternalSignalsForHost(ctx, invNet, "pods-wide", 10, true)
		mustT(t, err)
		if len(sigs) != 1 {
			t.Fatalf("signal not attributed to cidr_map owner: %+v", sigs)
		}
		if stale, err := st.ListExternalSignalsForHost(ctx, invNet, stale, 10, true); err != nil || len(stale) != 0 {
			t.Fatalf("signal attributed to stale provisional host: %+v %v", stale, err)
		}
	})
}

// Medium: lease withdrawals close only the lease owner's binding and never
// create hosts.
func TestReviewLeaseWithdrawal(t *testing.T) {
	eachStore(t, func(t *testing.T, st store.Store) {
		ctx := context.Background()
		e := newInvEnv(t, st)
		t0 := time.Now().UTC().Truncate(time.Second)
		withdraw := func(at time.Time, ip, mac string) protocol.TelemetryEvent {
			return protocol.TelemetryEvent{Kind: protocol.EventKindHostBinding, ObservedAt: at,
				HostBinding: &protocol.HostBindingObservation{IP: ip, MAC: mac, State: "dhcp_lease_end", Withdrawn: true}}
		}
		e.ingest(t, bindingEv(t0, "192.0.2.110", "02:00:5e:10:00:f1", "lease-a", false))
		owner := correlator.MACHostID("02:00:5e:10:00:f1")
		// A withdrawal from a different MAC is ignored and creates nothing.
		e.ingest(t, withdraw(t0.Add(time.Minute), "192.0.2.110", "02:00:5e:10:00:f2"))
		if got := resolveID(t, st, "192.0.2.110", t0.Add(2*time.Minute)); got != owner {
			t.Fatalf("foreign withdrawal closed binding: %q", got)
		}
		if _, err := st.GetHost(ctx, invNet, correlator.MACHostID("02:00:5e:10:00:f2")); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("withdrawal created a host: %v", err)
		}
		e.ingest(t, withdraw(t0.Add(3*time.Minute), "192.0.2.110", "02:00:5e:10:00:f1"))
		if got := resolveID(t, st, "192.0.2.110", t0.Add(4*time.Minute)); got != "" {
			t.Fatalf("owner withdrawal did not close binding: %q", got)
		}
		if got := resolveID(t, st, "192.0.2.110", t0.Add(2*time.Minute)); got != owner {
			t.Fatalf("history before withdrawal lost: %q", got)
		}
	})
}

// Medium: profile updates honor expected_updated_at; GET host returns the
// exact record (REST + policy service).
func TestReviewHostProfilePrecondition(t *testing.T) {
	eachStore(t, func(t *testing.T, st store.Store) {
		ctx := context.Background()
		e := newInvEnv(t, st)
		admin := e.principal(t, "admin-secret")
		id := "mac-02005e100101"
		_, err := st.EnsureObservedHost(ctx, store.HostRecord{ID: id, NetworkID: invNet})
		mustT(t, err)
		cur, err := st.GetHost(ctx, invNet, id)
		mustT(t, err)
		staleAt := cur.UpdatedAt.Add(-time.Minute)
		n1 := "First"
		if _, err := e.svc.Apply(ctx, admin, policy.Request{Operation: policy.OpUpdateHost, NetworkID: invNet,
			Profile: &policy.HostProfileSpec{HostID: id, DisplayName: &n1, ExpectedUpdatedAt: &staleAt}}); !errors.Is(err, policy.ErrHostChanged) {
			t.Fatalf("stale precondition accepted: %v", err)
		}

		mcpSrv := mcp.NewServer(st, e.auth, e.cfg.TrustedOrigins).WithPolicy(e.svc)
		srv := httptest.NewServer(api.NewServer(e.cfg, st, e.auth, e.cor, mcpSrv).WithPolicy(e.svc).Handler())
		defer srv.Close()
		do := func(method, path string, body any) (int, map[string]any) {
			var rd *bytes.Reader
			if body != nil {
				b, _ := json.Marshal(body)
				rd = bytes.NewReader(b)
			} else {
				rd = bytes.NewReader(nil)
			}
			req, _ := http.NewRequest(method, srv.URL+path, rd)
			req.Header.Set("Authorization", "Bearer admin-secret")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var out map[string]any
			_ = json.NewDecoder(resp.Body).Decode(&out)
			return resp.StatusCode, out
		}
		path := "/api/v1/hosts/" + invNet + "/" + id
		code, body := do(http.MethodGet, path, nil)
		hostObj, _ := body["host"].(map[string]any)
		if code != http.StatusOK || hostObj["id"] != id {
			t.Fatalf("GET host: %d %v", code, body)
		}
		readAt := hostObj["updated_at"]
		if code, _ := do(http.MethodGet, "/api/v1/hosts/"+invNet+"/nope", nil); code != http.StatusNotFound {
			t.Fatalf("GET missing host: %d", code)
		}
		code, body = do(http.MethodPost, path+"/profile", map[string]any{"display_name": "Desk", "expected_updated_at": readAt})
		if code != http.StatusOK {
			t.Fatalf("profile with fresh precondition: %d %v", code, body)
		}
		// Re-using the old snapshot now conflicts.
		code, body = do(http.MethodPost, path+"/profile", map[string]any{"role": "iot", "expected_updated_at": readAt})
		if code != http.StatusConflict || body["code"] != "stale_host" {
			t.Fatalf("stale profile write: want 409 stale_host, got %d %v", code, body)
		}
		if h, _ := st.GetHost(ctx, invNet, id); h.DisplayName != "Desk" || h.Role == "iot" {
			t.Fatalf("unexpected host after stale write: %+v", h)
		}
	})
}
