package sqlite

import (
	"context"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/store"
)

func applyMigrationFile(t *testing.T, st *Store, name string) {
	t.Helper()
	body, err := store.MigrationsFS.ReadFile("migrations/sqlite/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.writer.Exec(string(body)); err != nil {
		t.Fatalf("apply %s: %v", name, err)
	}
	if _, err := st.writer.Exec(`INSERT INTO schema_migrations (version, sha256, applied_at) VALUES (?, ?, ?)`,
		name, store.SHA256Hex(body), store.FormatTime(time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
}

// v014InsertRevision is the exact INSERT a v0.14.0 binary issues.
const v014InsertRevision = `INSERT INTO policy_revisions (network_id, revision, state_version, content_sha256, sha256, signature_ed25519, key_id, payload_json, issued_at, valid_until) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

// TestMigration0015To0016RevisionMLDSA65 upgrades a 0015 database holding an
// Ed25519-only revision, checks the row is unchanged with empty ML-DSA-65
// fields, round-trips a dual-signed revision, and checks a rolled-back
// v0.14.0 binary can still insert and read revisions after 0016.
func TestMigration0015To0016RevisionMLDSA65(t *testing.T) {
	ctx := context.Background()
	st := openV0013(t)
	applyMigrationFile(t, st, "0014_host_l7_inspect.sql")
	applyMigrationFile(t, st, "0015_agent_liveness.sql")
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := st.writer.Exec(v014InsertRevision, "net-m", 1, 1, "c1", "s1", "ed-sig-1", "kid", `{"a":1}`, store.FormatTime(now), store.FormatTime(now.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate 0015 -> 0016: %v", err)
	}
	old, err := st.GetRevision(ctx, "net-m", 1)
	if err != nil {
		t.Fatal(err)
	}
	if old.SignatureEd25519 != "ed-sig-1" || old.PayloadJSON != `{"a":1}` || old.SignatureMLDSA65 != "" || old.MLDSA65KeyID != "" {
		t.Fatalf("legacy revision after 0016: %+v", old)
	}
	rev := store.PolicyRevisionRecord{NetworkID: "net-m", Revision: 2, StateVersion: 2, ContentSHA256: "c2", SHA256: "s2", SignatureEd25519: "ed-sig-2",
		KeyID: "kid", SignatureMLDSA65: "ml-sig-2", MLDSA65KeyID: "mlkid", PayloadJSON: `{"a":2}`, IssuedAt: now, ValidUntil: now.Add(time.Hour)}
	if err := st.WithPolicyTx(ctx, func(tx store.PolicyTx) error { return tx.InsertRevision(ctx, rev) }); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetLatestRevision(ctx, "net-m")
	if err != nil || got.SignatureMLDSA65 != "ml-sig-2" || got.MLDSA65KeyID != "mlkid" || got.SignatureEd25519 != "ed-sig-2" {
		t.Fatalf("dual revision round trip: %+v %v", got, err)
	}
	// Rollback: the v0.14.0 INSERT (no ML-DSA columns) still works after 0016.
	if _, err := st.writer.Exec(v014InsertRevision, "net-m", 3, 3, "c3", "s3", "ed-sig-3", "kid", `{"a":3}`, store.FormatTime(now), store.FormatTime(now.Add(time.Hour))); err != nil {
		t.Fatalf("v0.14.0 insert after 0016: %v", err)
	}
	if r3, err := st.GetRevision(ctx, "net-m", 3); err != nil || r3.SignatureMLDSA65 != "" {
		t.Fatalf("v0.14.0 row: %+v %v", r3, err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("re-migrate: %v", err)
	}
}
