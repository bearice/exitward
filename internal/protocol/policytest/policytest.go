// Package policytest provides dual-signature fixtures shared by the tests of
// every policy verifier (agent syncer, nft-helper, proxy, evictor, exporters).
// It is imported only from _test.go files.
package policytest

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/bearice/exitward/internal/protocol"
)

// MLKey is an ML-DSA-65 signing key with its key id.
type MLKey struct {
	Priv *mldsa.PrivateKey
	Pub  *mldsa.PublicKey
	ID   string
}

// NewMLKey generates an ML-DSA-65 key.
func NewMLKey(t testing.TB) MLKey {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return MLKey{Priv: k, Pub: k.PublicKey(), ID: protocol.MLDSA65KeyID(k.PublicKey())}
}

// AddMLDSA65 returns env with an ML-DSA-65 signature (agent-policy context)
// over its exact payload bytes.
func AddMLDSA65(t testing.TB, env protocol.AgentPolicyEnvelope, k MLKey) protocol.AgentPolicyEnvelope {
	t.Helper()
	return addMLDSA65Ctx(t, env, k, protocol.MLDSA65ContextAgentPolicy)
}

func addMLDSA65Ctx(t testing.TB, env protocol.AgentPolicyEnvelope, k MLKey, ctx string) protocol.AgentPolicyEnvelope {
	t.Helper()
	sig, err := k.Priv.Sign(nil, env.PayloadJSON, &mldsa.Options{Context: ctx})
	if err != nil {
		t.Fatal(err)
	}
	env.SignatureMLDSA65 = base64.StdEncoding.EncodeToString(sig)
	env.MLDSA65KeyID = k.ID
	return env
}

// DualTrust pins one key per algorithm and requires both signatures.
func DualTrust(t testing.TB, pub ed25519.PublicKey, k MLKey) *protocol.PolicyTrust {
	t.Helper()
	tr, err := protocol.NewPolicyTrust(protocol.SignatureModeDual, []ed25519.PublicKey{pub}, []*mldsa.PublicKey{k.Pub})
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

// EdTrustWithML pins one key per algorithm but requires Ed25519 only.
func EdTrustWithML(t testing.TB, pub ed25519.PublicKey, k MLKey) *protocol.PolicyTrust {
	t.Helper()
	tr, err := protocol.NewPolicyTrust(protocol.SignatureModeEd25519, []ed25519.PublicKey{pub}, []*mldsa.PublicKey{k.Pub})
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

// MLDSATampers returns copies of a validly dual-signed env with only the
// ML-DSA-65 part broken in each way an attacker or bug could break it. Every
// one must be rejected in ed25519+mldsa65 mode; none affects Ed25519 mode.
func MLDSATampers(t testing.TB, env protocol.AgentPolicyEnvelope, k MLKey) map[string]protocol.AgentPolicyEnvelope {
	t.Helper()
	out := map[string]protocol.AgentPolicyEnvelope{}
	e := env
	e.SignatureMLDSA65 = ""
	out["mldsa_missing_signature"] = e
	out["mldsa_stripped_fields"] = env.WithoutMLDSA65()
	e = env
	e.SignatureMLDSA65 = "%%%not-base64%%%"
	out["mldsa_malformed_base64"] = e
	e = env
	e.SignatureMLDSA65 = base64.StdEncoding.EncodeToString([]byte("short"))
	out["mldsa_wrong_length"] = e
	e = env
	raw, _ := base64.StdEncoding.DecodeString(env.SignatureMLDSA65)
	raw = append([]byte(nil), raw...)
	raw[len(raw)/2] ^= 0x01
	e.SignatureMLDSA65 = base64.StdEncoding.EncodeToString(raw)
	out["mldsa_flipped_bit"] = e
	other := NewMLKey(t)
	e = addMLDSA65Ctx(t, env, other, protocol.MLDSA65ContextAgentPolicy)
	out["mldsa_unpinned_key"] = e
	e.MLDSA65KeyID = k.ID
	out["mldsa_unpinned_key_claiming_pinned_id"] = e
	e = env
	e.MLDSA65KeyID = ""
	out["mldsa_missing_key_id"] = e
	out["mldsa_wrong_context"] = addMLDSA65Ctx(t, env, k, protocol.MLDSA65ContextPolicyRevision)
	return out
}

// EdTampers returns copies of env with only the Ed25519 part broken. Every
// one must be rejected in both modes.
func EdTampers(t testing.TB, env protocol.AgentPolicyEnvelope) map[string]protocol.AgentPolicyEnvelope {
	t.Helper()
	out := map[string]protocol.AgentPolicyEnvelope{}
	e := env
	e.SignatureEd25519 = ""
	out["ed25519_missing"] = e
	e = env
	e.SignatureEd25519 = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	out["ed25519_zero"] = e
	e = env
	raw, _ := base64.StdEncoding.DecodeString(env.SignatureEd25519)
	raw = append([]byte(nil), raw...)
	raw[0] ^= 0x01
	e.SignatureEd25519 = base64.StdEncoding.EncodeToString(raw)
	out["ed25519_flipped_bit"] = e
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	e = env
	e.SignatureEd25519 = base64.StdEncoding.EncodeToString(ed25519.Sign(otherPriv, env.PayloadJSON))
	out["ed25519_other_key"] = e
	return out
}

// ReKey rewrites env's payload key_id to pub's id and re-signs it with priv
// (and k when non-nil). Used to build bundles under a rotated key.
func ReKey(t testing.TB, env protocol.AgentPolicyEnvelope, priv ed25519.PrivateKey, k *MLKey) protocol.AgentPolicyEnvelope {
	t.Helper()
	var b protocol.AgentPolicyBundle
	if err := json.Unmarshal(env.PayloadJSON, &b); err != nil {
		t.Fatal(err)
	}
	b.KeyID = protocol.ExpectedKeyID(priv.Public().(ed25519.PublicKey))
	return Sign(t, b, priv, k)
}

// Sign builds an envelope for b (digests filled in) signed by priv and, when
// k is non-nil, by k.
func Sign(t testing.TB, b protocol.AgentPolicyBundle, priv ed25519.PrivateKey, k *MLKey) protocol.AgentPolicyEnvelope {
	t.Helper()
	var err error
	if b.PolicyContentSHA256, err = (protocol.PolicyContent{Hosts: b.Content.Hosts, Rules: b.Content.Rules}).ContentDigest(); err != nil {
		t.Fatal(err)
	}
	if b.ContentSHA256, err = b.Content.ContentDigest(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	env := protocol.AgentPolicyEnvelope{PayloadJSON: raw, SHA256: sha256Hex(raw), SignatureEd25519: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, raw))}
	if k != nil {
		env = AddMLDSA65(t, env, *k)
	}
	return env
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
