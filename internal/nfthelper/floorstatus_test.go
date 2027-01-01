package nfthelper

import (
	"context"
	"encoding/base64"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/protocol/policytest"
)

func revAt(k testKey, rev int64) bundleOpts {
	o := renderFixture(k)
	o.rev, o.state, o.revSHA, o.issued = rev, rev, "rev-"+string(rune('a'+rev)), testNow.Add(time.Duration(rev)*time.Second)
	return o
}

func assertBlocked(t *testing.T, s *Server, path string, want ...string) protocol.NFTHelperStatus {
	t.Helper()
	st := s.Status()
	if !st.Blocked || !strings.Contains(st.BlockedReason, path) || !strings.Contains(st.BlockedReason, "manual reset required") {
		t.Fatalf("helper must report blocked with the file: %+v", st)
	}
	for _, w := range want {
		if !strings.Contains(st.BlockedReason, w) {
			t.Fatalf("blocked_reason lacks %q: %s", w, st.BlockedReason)
		}
	}
	// Agents that predate blocked/blocked_reason read last_error.
	if !strings.Contains(st.LastError, st.BlockedReason) {
		t.Fatalf("last_error must carry the blocked reason: %+v", st)
	}
	return st
}

// Re-review N1, first case: a corrupt <hwm>.mldsa65. The helper keeps
// enforcing the restored policy but refuses every update, and says so in its
// status (not only in last_rejection). It does not overwrite the corrupt file
// (which used to heal it silently on the next restart), the agent cannot
// clear or mask the reason, and moving the file aside recovers.
func TestHelperCorruptDualFloorBlocksVisibly(t *testing.T) {
	k := newTestKey(t)
	ml := policytest.NewMLKey(t)
	pinned := func(c *Config) { c.MLDSA65PublicKeys = []string{base64.StdEncoding.EncodeToString(ml.Pub.Bytes())} }
	s, _, cfg := newTestServer(t, k, pinned)
	stageCommit(t, s, dualEnvelope(t, k, ml, revAt(k, 6)))
	floorPath := cfg.HWMPath + ".mldsa65"
	garbage := []byte("{not json")
	if err := os.WriteFile(floorPath, garbage, 0o600); err != nil {
		t.Fatal(err)
	}
	restart := func() *Server {
		s, _, _ := newTestServer(t, k, func(c *Config) { c.HWMPath = cfg.HWMPath; pinned(c) })
		if err := s.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		return s
	}
	s = restart()
	st := assertBlocked(t, s, floorPath, "move the file aside")
	if st.Mode != ModeActive || st.AppliedRevision != 6 {
		t.Fatalf("the restored policy must stay enforced: %+v", st)
	}
	if raw, _ := os.ReadFile(floorPath); string(raw) != string(garbage) {
		t.Fatal("a floor file that failed to load must not be overwritten")
	}
	_, err := s.Stage(context.Background(), dualEnvelope(t, k, ml, revAt(k, 7)))
	if httpCode(err) != http.StatusConflict || !strings.Contains(err.Error(), floorPath) {
		t.Fatalf("stage must be refused with the reason: %v", err)
	}
	// N2: a bogus commit overwrites last_rejection but not the blocked reason.
	if _, err := s.Commit(context.Background(), protocol.NFTHelperCommitRequest{StageID: "bogus"}); httpCode(err) != http.StatusConflict {
		t.Fatalf("bogus commit: %v", err)
	}
	if st2 := s.Status(); !strings.Contains(st2.LastRejection, "unknown stage_id") || st2.BlockedReason != st.BlockedReason || !st2.Blocked {
		t.Fatalf("the agent must not be able to mask the blocked reason: %+v", st2)
	}
	// Still blocked after another restart: no silent self-healing.
	assertBlocked(t, restart(), floorPath)
	// Recovery: move the file aside; the floor is re-seeded from the
	// dual-signed mark.
	if err := os.Rename(floorPath, floorPath+".bad"); err != nil {
		t.Fatal(err)
	}
	s = restart()
	if st := s.Status(); st.Blocked || st.LastError != "" || st.MLDSA65FloorRevision != 6 || st.Mode != ModeActive {
		t.Fatalf("after moving the file aside: %+v", st)
	}
	stageCommit(t, s, dualEnvelope(t, k, ml, revAt(k, 7)))
}

// Re-review N1, second case, the reviewer's genuine sequence: the ML-DSA key
// is pinned (floor at 15), the server is rolled back and the Ed25519 key is
// rotated under it (newer Ed25519-only bundles 16 and 17 from the new key, so
// the normal mark shows the new key), then the old Ed25519 key is removed.
// The floor no longer verifies. The helper fails closed, says which key is
// missing and how to recover, and re-pinning the old key recovers.
func TestHelperDualFloorSignedByRemovedEd25519KeyBlocksVisibly(t *testing.T) {
	oldK, newK := newTestKey(t), newTestKey(t)
	ml := policytest.NewMLKey(t)
	mlPin := []string{base64.StdEncoding.EncodeToString(ml.Pub.Bytes())}
	both := func(hwm string) func(*Config) {
		return func(c *Config) {
			if hwm != "" {
				c.HWMPath = hwm
			}
			c.MLDSA65PublicKeys = mlPin
			c.AdditionalPublicKeys = []string{base64.StdEncoding.EncodeToString(newK.pub)}
		}
	}
	s, _, cfg := newTestServer(t, oldK, both(""))
	stageCommit(t, s, dualEnvelope(t, oldK, ml, revAt(oldK, 15)))
	stageCommit(t, s, makeEnvelope(newK, revAt(newK, 16)))
	if st := stageCommit(t, s, makeEnvelope(newK, revAt(newK, 17))); st.MLDSA65FloorRevision != 15 || st.AppliedRevision != 17 {
		t.Fatalf("setup: %+v", st)
	}
	floorPath := cfg.HWMPath + ".mldsa65"
	onlyNew := func(c *Config) { c.HWMPath = cfg.HWMPath; c.MLDSA65PublicKeys = mlPin }
	s, _, _ = newTestServer(t, newK, onlyNew)
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	st := assertBlocked(t, s, floorPath, protocol.ExpectedKeyID(oldK.pub), "is not pinned", "pin the key named above again",
		"mldsa65_floor_revision == applied_revision", "keep the old key pinned")
	if st.Mode != ModeActive || st.AppliedRevision != 17 {
		t.Fatalf("the restored policy must stay enforced: %+v", st)
	}
	if _, err := s.Stage(context.Background(), dualEnvelope(t, newK, ml, revAt(newK, 18))); httpCode(err) != http.StatusConflict {
		t.Fatalf("updates must be refused while blocked: %v", err)
	}
	// Follow the hint step by step. 1: pin the old key again and restart.
	s, _, _ = newTestServer(t, oldK, both(cfg.HWMPath))
	if err := s.Start(context.Background()); err != nil || s.Status().Blocked {
		t.Fatalf("re-pinned old key: %v %+v", err, s.Status())
	}
	// 2: the server is still rolled back, so the next bundle from the new
	// key is Ed25519-only. It applies, but the floor stays on the old key:
	// the hint's condition is not met yet.
	if st := stageCommit(t, s, makeEnvelope(newK, revAt(newK, 18))); st.AppliedRevision != 18 || st.MLDSA65FloorRevision != 15 {
		t.Fatalf("Ed25519-only bundle must not move the floor: %+v", st)
	}
	// Removing the old key now (what the earlier hint allowed) blocks again.
	early, _, _ := newTestServer(t, newK, onlyNew)
	if err := early.Start(context.Background()); err != nil || !early.Status().Blocked {
		t.Fatalf("removing the old key before floor == applied must block: %v %+v", err, early.Status())
	}
	// 3: keep the old key pinned; once the server signs with ML-DSA-65
	// again the floor catches up and floor == applied.
	s, _, _ = newTestServer(t, oldK, both(cfg.HWMPath))
	if err := s.Start(context.Background()); err != nil || s.Status().Blocked {
		t.Fatalf("re-pinned old key: %v %+v", err, s.Status())
	}
	if st := stageCommit(t, s, dualEnvelope(t, newK, ml, revAt(newK, 19))); st.MLDSA65FloorRevision != 19 || st.AppliedRevision != 19 {
		t.Fatalf("floor must move to the new key: %+v", st)
	}
	// 4: now remove the old key.
	s, _, _ = newTestServer(t, newK, onlyNew)
	if err := s.Start(context.Background()); err != nil || s.Status().Blocked || s.Status().Mode != ModeActive {
		t.Fatalf("after removing the old key again: %v %+v", err, s.Status())
	}
}

// Review N3: a floor whose ML-DSA-65 key was unpinned is ignored without
// blocking, and the status says so; the next dual-signed bundle clears it.
func TestHelperIgnoredDualFloorShownInStatus(t *testing.T) {
	k := newTestKey(t)
	oldML, newML := policytest.NewMLKey(t), policytest.NewMLKey(t)
	pin := func(ml policytest.MLKey, hwm string) func(*Config) {
		return func(c *Config) {
			if hwm != "" {
				c.HWMPath = hwm
			}
			c.MLDSA65PublicKeys = []string{base64.StdEncoding.EncodeToString(ml.Pub.Bytes())}
		}
	}
	s, _, cfg := newTestServer(t, k, pin(oldML, ""))
	stageCommit(t, s, dualEnvelope(t, k, oldML, revAt(k, 3)))
	s, _, _ = newTestServer(t, k, pin(newML, cfg.HWMPath))
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	st := s.Status()
	if st.Blocked || st.MLDSA65FloorRevision != 0 || !strings.Contains(st.MLDSA65FloorIgnored, "revision 3") ||
		!strings.Contains(st.MLDSA65FloorIgnored, oldML.ID) || !strings.Contains(st.MLDSA65FloorIgnored, "is not pinned") {
		t.Fatalf("ignored floor must be shown as information: %+v", st)
	}
	if st := stageCommit(t, s, dualEnvelope(t, k, newML, revAt(k, 4))); st.MLDSA65FloorRevision != 4 || st.MLDSA65FloorIgnored != "" {
		t.Fatalf("a new dual-signed bundle must re-seed the floor: %+v", st)
	}
}

// The normal mark (hwm_path) failing to load reports blocked too, with the
// file and the recovery, and does not depend on last_error surviving.
func TestHelperCorruptHighWaterMarkReportsBlocked(t *testing.T) {
	k := newTestKey(t)
	s, _, cfg := newTestServer(t, k, nil)
	stageCommit(t, s, makeEnvelope(k, renderFixture(k)))
	if err := os.WriteFile(cfg.HWMPath, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, _, _ = newTestServer(t, k, func(c *Config) { c.HWMPath = cfg.HWMPath })
	_ = s.Start(context.Background())
	if st := assertBlocked(t, s, cfg.HWMPath, "move the file aside"); st.Mode != ModeBootstrap {
		t.Fatalf("corrupt normal mark: %+v", st)
	}
}
