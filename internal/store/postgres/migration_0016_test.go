package postgres

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/store"
)

// TestRevisionMLDSA65ColumnsPostgres (EXITWARD_TEST_PG_DSN): migration 0016
// round-trips the ML-DSA-65 revision signature, and a rolled-back v0.14.0
// binary's INSERT (no ML-DSA-65 columns) still works and reads back empty.
func TestRevisionMLDSA65ColumnsPostgres(t *testing.T) {
	dsn := os.Getenv("EXITWARD_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("EXITWARD_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	schema := "exitward_ml_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	_ = admin.Close(ctx)
	t.Cleanup(func() {
		if c, err := pgx.Connect(context.Background(), dsn); err == nil {
			_, _ = c.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE")
			_ = c.Close(context.Background())
		}
	})
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	qv := u.Query()
	qv.Set("search_path", schema)
	u.RawQuery = qv.Encode()
	st, err := Open(ctx, config.DatabaseConfig{Driver: "postgres", DSN: u.String(), MaxOpenConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	rev := store.PolicyRevisionRecord{NetworkID: "net-m", Revision: 1, StateVersion: 1, ContentSHA256: "c1", SHA256: "s1", SignatureEd25519: "ed1",
		KeyID: "kid", SignatureMLDSA65: "ml1", MLDSA65KeyID: "mlkid", PayloadJSON: `{"a":1}`, IssuedAt: now, ValidUntil: now.Add(time.Hour)}
	if err := st.WithPolicyTx(ctx, func(tx store.PolicyTx) error { return tx.InsertRevision(ctx, rev) }); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetLatestRevision(ctx, "net-m")
	if err != nil || got.SignatureMLDSA65 != "ml1" || got.MLDSA65KeyID != "mlkid" {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	if _, err := st.pool.Exec(ctx, `INSERT INTO policy_revisions (network_id, revision, state_version, content_sha256, sha256, signature_ed25519, key_id, payload_json, issued_at, valid_until) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		"net-m", 2, 2, "c2", "s2", "ed2", "kid", `{"a":2}`, now, now.Add(time.Hour)); err != nil {
		t.Fatalf("v0.14.0 insert after 0016: %v", err)
	}
	if r2, err := st.GetRevision(ctx, "net-m", 2); err != nil || r2.SignatureMLDSA65 != "" || r2.MLDSA65KeyID != "" || r2.SignatureEd25519 != "ed2" {
		t.Fatalf("v0.14.0 row: %+v %v", r2, err)
	}
}
