package integration_test

import (
	"context"
	"encoding/json"
	"fmt"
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

// TestDualSignatureGate drives the real server end to end: it publishes both
// public keys (REST, MCP), signs revisions and agent bundles with both, and an
// agent configured only from the published keys in ed25519+mldsa65 mode syncs.
// It also relays an Ed25519-only revision written before the upgrade.
func TestDualSignatureGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) {
			ctx := context.Background()
			e := newDynEnv(t, st)
			sg := e.svc.Signer()

			code, _, raw := phase3HTTP(t, e, "GET", "/api/v1/revisions/latest?network_id=net-p", "agent-p-secret", nil, nil)
			var latest struct {
				Algorithm           string                 `json:"algorithm"`
				Algorithms          []string               `json:"algorithms"`
				KeyID               string                 `json:"key_id"`
				PublicKeyB64        string                 `json:"public_key_b64"`
				MLDSA65KeyID        string                 `json:"mldsa65_key_id"`
				MLDSA65PublicKeyB64 string                 `json:"mldsa65_public_key_b64"`
				SigningKeys         []policy.PublicKeyInfo `json:"signing_keys"`
			}
			if code != 200 || json.Unmarshal(raw, &latest) != nil {
				t.Fatalf("latest: %d %s", code, raw)
			}
			if latest.Algorithm != "ed25519" || latest.KeyID != sg.KeyID() || latest.MLDSA65KeyID != sg.MLDSA65KeyID() ||
				strings.Join(latest.Algorithms, ",") != "ed25519,ml-dsa-65" || len(latest.SigningKeys) != 2 ||
				latest.SigningKeys[1].Algorithm != "ml-dsa-65" || !strings.Contains(latest.SigningKeys[1].PublicKeyPEM, "BEGIN PUBLIC KEY") {
				t.Fatalf("published keys: %+v", latest)
			}
			_, m := phase3MCP(t, e, "get_latest_revision", map[string]any{"network_id": "net-p"})
			if s := fmt.Sprint(m); !strings.Contains(s, sg.MLDSA65KeyID()) || !strings.Contains(s, "ml-dsa-65") {
				t.Fatalf("MCP keys: %v", m)
			}

			// A revision carries both signatures over the same payload.
			adminP, _ := e.auth.AuthenticateAPI("admin-secret", time.Now().UTC())
			if _, err := e.svc.Apply(ctx, adminP, policy.Request{Operation: policy.OpUpsertRule, NetworkID: "net-p",
				Rule: hostRule("ws-1", "deny", "dual.example.org", 443), Reason: "dual"}); err != nil {
				t.Fatal(err)
			}
			rev, err := st.GetLatestRevision(ctx, "net-p")
			if err != nil || rev.SignatureMLDSA65 == "" || rev.MLDSA65KeyID != sg.MLDSA65KeyID() {
				t.Fatalf("revision: %+v %v", rev, err)
			}
			if _, err := sg.Trust().VerifyPolicySnapshot([]byte(rev.PayloadJSON), rev.SHA256, rev.SignatureEd25519, rev.MLDSA65KeyID, rev.SignatureMLDSA65); err != nil {
				t.Fatal(err)
			}
			if _, err := sg.Trust().VerifyPolicySnapshot([]byte(rev.PayloadJSON), rev.SHA256, rev.SignatureEd25519, rev.MLDSA65KeyID, ""); err == nil {
				t.Fatal("revision without ML-DSA signature verified in dual mode")
			}
			code, _, raw = phase3HTTP(t, e, "GET", "/api/v1/revisions/latest?network_id=net-p", "agent-p-secret", nil, nil)
			if code != 200 || !strings.Contains(string(raw), `"signature_mldsa65":"`) {
				t.Fatalf("REST revision lacks ML-DSA signature: %s", raw)
			}

			// An Ed25519-only revision (written by v0.14.0 before the upgrade)
			// still relays: the floor trust needs Ed25519 only.
			snap := protocol.PolicySnapshot{SchemaVersion: protocol.PolicySchemaV1, NetworkID: "net-p", Revision: rev.Revision + 1, StateVersion: rev.StateVersion,
				KeyID: sg.KeyID(), Enforcement: protocol.EnforcementDesiredOnly, Content: protocol.PolicyContent{Hosts: []protocol.PolicyHost{}, Rules: []protocol.PolicyRule{}}}
			snap.ContentSHA256, _ = snap.Content.ContentDigest()
			payload, _ := json.Marshal(snap)
			sum, edSig := sg.Sign(payload)
			now := time.Now().UTC()
			if err := st.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
				if err := tx.InsertRevision(ctx, store.PolicyRevisionRecord{NetworkID: "net-p", Revision: snap.Revision, StateVersion: snap.StateVersion,
					ContentSHA256: snap.ContentSHA256, SHA256: sum, SignatureEd25519: edSig, KeyID: sg.KeyID(), PayloadJSON: string(payload), IssuedAt: now, ValidUntil: now.Add(time.Hour)}); err != nil {
					return err
				}
				return tx.InsertOutbox(ctx, store.PolicyOutboxRecord{NetworkID: "net-p", Revision: snap.Revision, SHA256: sum, Status: "pending", CreatedAt: now})
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := e.svc.RelayOutbox(ctx); err != nil {
				t.Fatalf("relay with legacy revision: %v", err)
			}

			// An agent pinned from the published keys, requiring both, syncs.
			cfg := config.PolicySyncConfig{Enabled: true, PublicKey: latest.PublicKeyB64, CachePath: t.TempDir() + "/cache.json", SyncIntervalSec: 30, MaxClockSkewSec: 300}
			cfg.MLDSA65PublicKeys = []string{latest.MLDSA65PublicKeyB64}
			cfg.SignatureMode = "ed25519+mldsa65"
			ps, err := edge.NewPolicySyncer(e.srv.Client(), e.srv.URL, "agent-p-secret", cfg)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ps.SyncOnce(ctx); err != nil {
				t.Fatalf("dual-mode agent against the real server: %v", err)
			}
			if c := ps.Status().Counters; c["signature_requires_mldsa65"] != 1 || c["signature_mldsa65_verified"] != 1 {
				t.Fatalf("agent counters: %+v", c)
			}
			env, ok := ps.CurrentEnvelope()
			if !ok || env.MLDSA65KeyID != sg.MLDSA65KeyID() {
				t.Fatalf("envelope: %+v", env)
			}
			// v0.14.0 agents and helpers re-marshal payload_json and require
			// identical bytes: it must carry exactly the v0.14.0 fields, with
			// key_id still the Ed25519 key id.
			var fields map[string]json.RawMessage
			_ = json.Unmarshal(env.PayloadJSON, &fields)
			var keys []string
			for k := range fields {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			if strings.Join(keys, ",") != "agent_id,content,content_sha256,enforcement,issued_at,key_id,network_id,policy_content_sha256,policy_revision,policy_revision_sha256,schema_version,state_version,valid_until" {
				t.Fatalf("payload_json fields changed: %v", keys)
			}
			legacy, err := protocol.Ed25519Trust(sg.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := legacy.VerifyAgentPolicyEnvelope(env.WithoutMLDSA65(), time.Now().UTC(), time.Minute); err != nil {
				t.Fatalf("v0.14.0-style verifier rejects the new server's bundle: %v", err)
			}
		})
	}
}

// TestSigningKeyRegistryGate checks the real stores refuse a silently
// replaced signing key and accept a deliberate rotation.
func TestSigningKeyRegistryGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			now := time.Now().UTC().Truncate(time.Second)
			s1, err := policy.LoadSigner(ctx, config.PolicyConfig{DataDir: dir}, "", st, nil, now)
			if err != nil {
				t.Fatal(err)
			}
			keys, err := st.ListSigningKeys(ctx)
			if err != nil || len(keys) != 2 {
				t.Fatalf("registry: %+v %v", keys, err)
			}
			if err := os.Remove(dir + "/policy_signing_mldsa65.pem"); err != nil {
				t.Fatal(err)
			}
			if _, err := policy.LoadSigner(ctx, config.PolicyConfig{DataDir: dir}, "", st, nil, now); err == nil || !strings.Contains(err.Error(), s1.MLDSA65KeyID()) {
				t.Fatalf("lost key not refused: %v", err)
			}
			// A rotation never generates a key (re-review B2): with the new
			// key file missing it fails and leaves the registry unchanged.
			rot := config.PolicyConfig{DataDir: dir, MLDSA65RotateFromKeyID: s1.MLDSA65KeyID()}
			if _, err := policy.LoadSigner(ctx, rot, "", st, nil, now.Add(time.Minute)); err == nil || !strings.Contains(err.Error(), "never generates") {
				t.Fatalf("rotation without a key file: %v", err)
			}
			if after, _ := st.ListSigningKeys(ctx); len(after) != 2 {
				t.Fatalf("registry changed by a refused rotation: %+v", after)
			}
			gk, err := policy.GenerateKeyFile(dir+"/policy_signing_mldsa65.pem", policy.AlgorithmMLDSA65)
			if err != nil {
				t.Fatal(err)
			}
			s2, err := policy.LoadSigner(ctx, rot, "", st, nil, now.Add(time.Minute))
			if err != nil || s2.MLDSA65KeyID() != gk.KeyID || s2.KeyID() != s1.KeyID() {
				t.Fatalf("deliberate rotation: %v", err)
			}
			keys, _ = st.ListSigningKeys(ctx)
			retired := 0
			for _, k := range keys {
				if k.RetiredAt != nil {
					retired++
					if k.KeyID != s1.MLDSA65KeyID() {
						t.Fatalf("wrong key retired: %+v", k)
					}
				}
			}
			if len(keys) != 3 || retired != 1 {
				t.Fatalf("registry after rotation: %+v", keys)
			}
			if _, err := policy.LoadSigner(ctx, config.PolicyConfig{DataDir: dir}, "", st, nil, now.Add(2*time.Minute)); err != nil {
				t.Fatalf("restart after rotation: %v", err)
			}
		})
	}
}
