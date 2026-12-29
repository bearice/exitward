package integration_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/store"
)

// Regression gates for the v0.3.0 pre-release audit: H1 (exact-row bulk
// confirmation), M6 (single active status filter) and L1 (shared filter race).

func seedBulkReview(t *testing.T, db store.Store, host, target, status string, risk int) string {
	t.Helper()
	_, it, err := db.UpsertActiveReview(context.Background(), store.ReviewItemRecord{NetworkID: "net-p", HostID: host, TargetType: "domain",
		Target: target, L4Proto: "tcp", DstPort: 443, TriggerReasons: []string{"first_seen"}, Status: status, RiskScore: risk,
		EvidenceDigest: "d-" + target, EvidenceJSON: `{"seed":true}`})
	if err != nil {
		t.Fatal(err)
	}
	return it.ID
}

func getRev(t *testing.T, db store.Store, id string) *store.ReviewItemRecord {
	t.Helper()
	d, err := db.GetReviewDetail(context.Background(), []string{"net-p"}, id)
	if err != nil {
		t.Fatal(err)
	}
	return &d.Item
}

// TestAuditH1BulkConfirmationBindsExactRows: a protected confirmation token
// and an ordinary dry-run selection digest must never resolve rows other than
// the previewed (id, host, version, evidence_digest) tuples.
func TestAuditH1BulkConfirmationBindsExactRows(t *testing.T) {
	eachStore(t, func(t *testing.T, db store.Store) {
		ctx := context.Background()
		e := newDynEnv(t, db)
		p := e.principalFor(t, "admin-secret")

		// --- protected host: A previewed, then B arrives and A's evidence moves it behind B.
		a := seedBulkReview(t, db, "srv-1", "a.example.org", "needs_human", 10)
		req := policy.BulkDismissRequest{NetworkID: "net-p", Filter: &policy.BulkDismissFilter{HostID: "srv-1"}, Limit: 1, DryRun: true}
		pv, err := e.svc.BulkDismissReviews(ctx, p, req)
		if err != nil {
			t.Fatal(err)
		}
		if pv.SelectionDigest == "" || pv.ConfirmationToken == "" || pv.SampleIDs[0] != a {
			t.Fatalf("preview: %+v", pv)
		}
		time.Sleep(5 * time.Millisecond)
		b := seedBulkReview(t, db, "srv-1", "b.example.org", "needs_human", 99)
		if ok, err := db.UpdateReviewEvidence(ctx, "net-p", a, "d-a.example.org", `{"changed":true}`, "d2", time.Now().UTC().Add(time.Second)); err != nil || !ok {
			t.Fatal(ok, err)
		}
		exec := req
		exec.DryRun = false
		exec.ExpectedCount = pv.SelectedCount
		exec.Reason = "reviewed first item"
		exec.ConfirmationToken = pv.ConfirmationToken
		if _, err := e.svc.BulkDismissReviews(ctx, p, exec); !errors.Is(err, policy.ErrSelectionChanged) {
			t.Fatalf("drifted protected confirmation: %v, want ErrSelectionChanged", err)
		}
		for _, id := range []string{a, b} {
			if it := getRev(t, db, id); it.Status != "needs_human" {
				t.Fatalf("review %s must stay active: %+v", id, it)
			}
		}
		// The rejected token's nonce is not consumed, but it stays bound to
		// the old rows; a fresh preview confirms the new exact selection.
		pv2, err := e.svc.BulkDismissReviews(ctx, p, req)
		if err != nil || pv2.SampleIDs[0] != b || pv2.SelectionDigest == pv.SelectionDigest {
			t.Fatalf("fresh preview: %+v %v", pv2, err)
		}
		exec.ConfirmationToken = pv2.ConfirmationToken
		exec.ExpectedSelectionDigest = pv2.SelectionDigest
		out, err := e.svc.BulkDismissReviews(ctx, p, exec)
		if err != nil || len(out.DismissedIDs) != 1 || out.DismissedIDs[0] != b {
			t.Fatalf("confirmed fresh selection: %+v %v", out, err)
		}

		// --- token whose selection vanished (protected set now empty) is a conflict, not 404.
		pv3, err := e.svc.BulkDismissReviews(ctx, p, req)
		if err != nil || pv3.SampleIDs[0] != a {
			t.Fatalf("preview a: %+v %v", pv3, err)
		}
		it := getRev(t, db, a)
		if err := db.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
			return tx.ResolveReview(ctx, "net-p", a, it.Version, it.EvidenceDigest, "suppressed", "dismiss", "elsewhere", "t", time.Now().UTC())
		}); err != nil {
			t.Fatal(err)
		}
		exec.ConfirmationToken, exec.ExpectedSelectionDigest, exec.ExpectedCount = pv3.ConfirmationToken, "", 0
		if _, err := e.svc.BulkDismissReviews(ctx, p, exec); !errors.Is(err, policy.ErrSelectionChanged) {
			t.Fatalf("emptied protected selection: %v, want ErrSelectionChanged", err)
		}

		// --- ordinary (unprotected) dry run returns a selection precondition.
		w1 := seedBulkReview(t, db, "ws-1", "w1.example.org", "new", 10)
		plain := policy.BulkDismissRequest{NetworkID: "net-p", Filter: &policy.BulkDismissFilter{HostID: "ws-1"}, DryRun: true}
		pvp, err := e.svc.BulkDismissReviews(ctx, p, plain)
		if err != nil || pvp.RequiresConfirmation || pvp.SelectionDigest == "" {
			t.Fatalf("plain preview: %+v %v", pvp, err)
		}
		w1it := getRev(t, db, w1)
		if ok, err := db.UpdateReviewEvidence(ctx, "net-p", w1, w1it.EvidenceDigest, `{"changed":1}`, "d-w1-2", time.Now().UTC()); err != nil || !ok {
			t.Fatal(ok, err)
		}
		plain.DryRun, plain.Reason, plain.ExpectedCount, plain.ExpectedSelectionDigest = false, "noise", 1, pvp.SelectionDigest
		if _, err := e.svc.BulkDismissReviews(ctx, p, plain); !errors.Is(err, policy.ErrSelectionChanged) {
			t.Fatalf("drifted plain selection: %v", err)
		}

		// --- REST maps drift to 409 selection_changed.
		code, _, body := e.hc.do(http.MethodPost, "admin-secret", "/api/v1/reviews/bulk-dismiss", "", map[string]any{
			"network_id": "net-p", "filter": map[string]any{"host_id": "ws-1"}, "reason": "noise", "expected_selection_digest": pvp.SelectionDigest})
		if code != http.StatusConflict || body["code"] != "selection_changed" {
			t.Fatalf("REST drift: %d %v", code, body)
		}
		code, _, dry := e.hc.do(http.MethodPost, "admin-secret", "/api/v1/reviews/bulk-dismiss", "", map[string]any{
			"network_id": "net-p", "filter": map[string]any{"host_id": "ws-1"}, "dry_run": true})
		if code != http.StatusOK || dry["selection_digest"] == "" {
			t.Fatalf("REST dry run: %d %v", code, dry)
		}
		code, _, done := e.hc.do(http.MethodPost, "admin-secret", "/api/v1/reviews/bulk-dismiss", "", map[string]any{
			"network_id": "net-p", "filter": map[string]any{"host_id": "ws-1"}, "reason": "noise", "expected_selection_digest": dry["selection_digest"]})
		if code != http.StatusOK || done["dismissed_count"] != float64(1) {
			t.Fatalf("REST exact execute: %d %v", code, done)
		}
	})
}

// TestAuditM6BulkStatusFilter: a single active status narrows SQL, digest,
// REST, MCP and the Console request body; it never broadens to every active row.
func TestAuditM6BulkStatusFilter(t *testing.T) {
	eachStore(t, func(t *testing.T, db store.Store) {
		ctx := context.Background()
		e := newDynEnv(t, db)
		p := e.principalFor(t, "admin-secret")
		n1 := seedBulkReview(t, db, "ws-1", "n1.example.org", "new", 10)
		h1 := seedBulkReview(t, db, "ws-1", "h1.example.org", "needs_human", 10)
		_ = seedBulkReview(t, db, "ws-2", "n2.example.org", "new", 10)

		pv, err := e.svc.BulkDismissReviews(ctx, p, policy.BulkDismissRequest{NetworkID: "net-p", Filter: &policy.BulkDismissFilter{Status: "needs_human"}, DryRun: true})
		if err != nil || pv.SelectedCount != 1 || pv.SampleIDs[0] != h1 {
			t.Fatalf("needs_human selection: %+v %v", pv, err)
		}
		pvAll, err := e.svc.BulkDismissReviews(ctx, p, policy.BulkDismissRequest{NetworkID: "net-p", ConfirmAllInNetwork: true, DryRun: true})
		if err != nil || pvAll.OperationDigest == pv.OperationDigest || pvAll.SelectedCount < 3 {
			t.Fatalf("status must be part of the selection digest: %+v %v", pvAll, err)
		}
		for _, bad := range []string{"suppressed", "approved", "bogus"} {
			if _, err := e.svc.BulkDismissReviews(ctx, p, policy.BulkDismissRequest{NetworkID: "net-p", Filter: &policy.BulkDismissFilter{Status: bad}, DryRun: true}); !errors.Is(err, policy.ErrInvalid) {
				t.Fatalf("status %q: %v", bad, err)
			}
		}
		// REST
		code, _, out := e.hc.do(http.MethodPost, "admin-secret", "/api/v1/reviews/bulk-dismiss", "", map[string]any{
			"network_id": "net-p", "filter": map[string]any{"status": "new", "host_id": "ws-1"}, "reason": "noise"})
		if code != http.StatusOK || out["dismissed_count"] != float64(1) {
			t.Fatalf("REST status filter: %d %v", code, out)
		}
		if it := getRev(t, db, n1); it.Status != "suppressed" {
			t.Fatalf("n1 should be dismissed: %s", it.Status)
		}
		if it := getRev(t, db, h1); it.Status != "needs_human" {
			t.Fatalf("needs_human row must survive a status=new dismissal: %s", it.Status)
		}
		// MCP
		res := callMCPTool(t, e.srv.URL+"/mcp", "admin-secret", "bulk_dismiss_reviews", map[string]any{
			"network_id": "net-p", "status": "new", "dry_run": true, "reason": "x"})
		if !strings.Contains(res, `\"selected_count\":1`) || !strings.Contains(res, `\"selection_digest\":\"`) {
			t.Fatalf("MCP status filter: %s", res)
		}
	})
}

// TestAuditM6ConsoleBulkFilterBody runs the Console's pure request builder in
// node and checks that a single status chip is submitted as filter.status.
func TestAuditM6ConsoleBulkFilterBody(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	src, err := os.ReadFile(filepath.Join("web", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	i, j := strings.Index(s, "// BEGIN bulkFilterRequest"), strings.Index(s, "// END bulkFilterRequest")
	if i < 0 || j < i {
		t.Fatal("bulkFilterRequest markers missing")
	}
	for _, needle := range []string{"expected_selection_digest: pv.selection_digest", "bulkFilterRequest(params, status, bulkNetwork(), BULK_MAX_LIMIT)"} {
		if !strings.Contains(s, needle) {
			t.Fatalf("app.js missing %q", needle)
		}
	}
	script := s[i:j] + `
const out = {};
for (const st of ['open', 'new', 'needs_human']) out[st] = bulkFilterRequest({}, st, 'net-p', 500).body;
out.hosted = bulkFilterRequest({ host_id: 'ws-1' }, 'agent_triaged', 'net-p', 500).body;
process.stdout.write(JSON.stringify(out));`
	p := filepath.Join(t.TempDir(), "probe.js")
	if err := os.WriteFile(p, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := exec.Command(node, p).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, raw)
	}
	var got map[string]map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	if got["open"]["confirm_all_in_network"] != true || got["open"]["filter"] != nil {
		t.Fatalf("open: %v", got["open"])
	}
	for _, st := range []string{"new", "needs_human"} {
		f, _ := got[st]["filter"].(map[string]any)
		if got[st]["confirm_all_in_network"] != nil || f["status"] != st {
			t.Fatalf("%s must send filter.status without confirm_all: %v", st, got[st])
		}
	}
	if f, _ := got["hosted"]["filter"].(map[string]any); f["status"] != "agent_triaged" || f["host_id"] != "ws-1" {
		t.Fatalf("hosted: %v", got["hosted"])
	}
}

// TestAuditL1SharedBulkFilterNoRace: concurrent Go callers sharing one filter
// pointer must not race (run under -race).
func TestAuditL1SharedBulkFilterNoRace(t *testing.T) {
	eachStore(t, func(t *testing.T, db store.Store) {
		ctx := context.Background()
		e := newDynEnv(t, db)
		p := e.principalFor(t, "admin-secret")
		seedBulkReview(t, db, "ws-1", "r1.example.org", "new", 10)
		shared := &policy.BulkDismissFilter{HostID: "  ws-1  ", Status: " new "}
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := e.svc.BulkDismissReviews(ctx, p, policy.BulkDismissRequest{NetworkID: "net-p", Filter: shared, DryRun: true}); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		if shared.HostID != "  ws-1  " || shared.Status != " new " {
			t.Fatalf("caller filter mutated: %+v", shared)
		}
	})
}
