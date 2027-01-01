package protocol_test

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/protocol/policytest"
)

func bundle(pub ed25519.PublicKey, now time.Time) protocol.AgentPolicyBundle {
	return protocol.AgentPolicyBundle{SchemaVersion: protocol.AgentPolicySchemaV1, AgentID: "gw", NetworkID: "net", PolicyRevision: 1,
		PolicyRevisionSHA256: strings.Repeat("a", 64), StateVersion: 1, IssuedAt: now.Format(time.RFC3339Nano),
		ValidUntil: now.Add(time.Hour).Format(time.RFC3339Nano), KeyID: protocol.ExpectedKeyID(pub), Enforcement: protocol.EnforcementDesiredOnly,
		Content: protocol.AgentPolicyContent{Hosts: []protocol.PolicyHost{}, AddressBindings: []protocol.PolicyAddressBinding{},
			CIDRBindings: []protocol.PolicyCIDRBinding{}, Rules: []protocol.PolicyRule{}, MandatoryDenies: []protocol.PolicyMandatoryDeny{}}}
}

func TestDualModeRejectsEveryMLDSATamperAndEd25519ModeIgnoresThem(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	k := policytest.NewMLKey(t)
	now := time.Now().UTC()
	env := policytest.Sign(t, bundle(pub, now), priv, &k)
	dual := policytest.DualTrust(t, pub, k)
	edOnly := policytest.EdTrustWithML(t, pub, k)

	b, chk, err := dual.VerifyAgentPolicyEnvelopeDetail(env, now, 0)
	if err != nil || b == nil || !chk.MLDSA65Verified() || chk.Ed25519KeyID != protocol.ExpectedKeyID(pub) || chk.MLDSA65KeyID != k.ID {
		t.Fatalf("valid dual envelope: %v %+v", err, chk)
	}
	for name, bad := range policytest.MLDSATampers(t, env, k) {
		if _, err := dual.VerifyAgentPolicyEnvelope(bad, now, 0); err == nil {
			t.Errorf("dual mode accepted %s", name)
		}
		_, chk, err := edOnly.VerifyAgentPolicyEnvelopeDetail(bad, now, 0)
		if err != nil {
			t.Errorf("ed25519 mode rejected %s: %v", name, err)
		}
		if chk.MLDSA65Verified() || chk.MLDSA65Error == "" {
			t.Errorf("ed25519 mode reported %s as ML-DSA verified: %+v", name, chk)
		}
	}
	for name, bad := range policytest.EdTampers(t, env) {
		if _, err := dual.VerifyAgentPolicyEnvelope(bad, now, 0); err == nil {
			t.Errorf("dual mode accepted %s", name)
		}
		if _, err := edOnly.VerifyAgentPolicyEnvelope(bad, now, 0); err == nil {
			t.Errorf("ed25519 mode accepted %s", name)
		}
	}
	// Payload tampering breaks both signatures (they cover the same bytes).
	var bb protocol.AgentPolicyBundle
	_ = json.Unmarshal(env.PayloadJSON, &bb)
	bb.StateVersion++
	raw, _ := json.Marshal(bb)
	bad := env
	bad.PayloadJSON = raw
	if _, err := dual.VerifyAgentPolicyEnvelope(bad, now, 0); err == nil {
		t.Fatal("accepted payload tampering")
	}
	// The floor trust (stored high-water marks) ignores ML-DSA entirely.
	if _, err := dual.FloorOnly().VerifyAgentPolicyEnvelope(env.WithoutMLDSA65(), now, 0); err != nil {
		t.Fatalf("floor trust rejected legacy envelope: %v", err)
	}
	if !dual.RequiresMLDSA65() || dual.FloorOnly().RequiresMLDSA65() {
		t.Fatal("FloorOnly must not alter the original trust")
	}
}

func TestMLDSASignatureCoversSamePayloadBytesWithContext(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	k := policytest.NewMLKey(t)
	now := time.Now().UTC()
	env := policytest.Sign(t, bundle(pub, now), priv, &k)
	sig, _ := base64.StdEncoding.DecodeString(env.SignatureMLDSA65)
	if err := mldsa.Verify(k.Pub, env.PayloadJSON, sig, &mldsa.Options{Context: protocol.MLDSA65ContextAgentPolicy}); err != nil {
		t.Fatalf("ML-DSA signature is not over payload_json with the agent-policy context: %v", err)
	}
	if err := mldsa.Verify(k.Pub, env.PayloadJSON, sig, nil); err == nil {
		t.Fatal("ML-DSA signature verified without its context string")
	}
	if protocol.MLDSA65ContextAgentPolicy == protocol.MLDSA65ContextPolicyRevision {
		t.Fatal("contexts must differ")
	}
}

func TestLegacyEnvelopeEncodingUnchanged(t *testing.T) {
	// v0.14.0 helpers decode stage requests with DisallowUnknownFields, so an
	// envelope without ML-DSA must marshal with exactly the v0.14.0 fields.
	raw, _ := json.Marshal(protocol.AgentPolicyEnvelope{PayloadJSON: json.RawMessage(`{}`), SHA256: "s", SignatureEd25519: "e"})
	if string(raw) != `{"payload_json":{},"sha256":"s","signature_ed25519":"e"}` {
		t.Fatalf("legacy envelope encoding changed: %s", raw)
	}
}

func TestTrustRotationAcceptsAnyPinnedPair(t *testing.T) {
	oldPub, oldPriv, _ := ed25519.GenerateKey(rand.Reader)
	newPub, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	oldML, newML := policytest.NewMLKey(t), policytest.NewMLKey(t)
	now := time.Now().UTC()
	both, err := protocol.NewPolicyTrust(protocol.SignatureModeDual, []ed25519.PublicKey{oldPub, newPub}, []*mldsa.PublicKey{oldML.Pub, newML.Pub})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		ed   ed25519.PrivateKey
		pub  ed25519.PublicKey
		ml   policytest.MLKey
	}{{"old/old", oldPriv, oldPub, oldML}, {"new/new", newPriv, newPub, newML}, {"old/new", oldPriv, oldPub, newML}, {"new/old", newPriv, newPub, oldML}} {
		env := policytest.Sign(t, bundle(c.pub, now), c.ed, &c.ml)
		if _, err := both.VerifyAgentPolicyEnvelope(env, now, 0); err != nil {
			t.Errorf("%s rejected: %v", c.name, err)
		}
	}
	onlyNew, _ := protocol.NewPolicyTrust(protocol.SignatureModeDual, []ed25519.PublicKey{newPub}, []*mldsa.PublicKey{newML.Pub})
	if _, err := onlyNew.VerifyAgentPolicyEnvelope(policytest.Sign(t, bundle(oldPub, now), oldPriv, &newML), now, 0); err == nil {
		t.Fatal("removed Ed25519 key still accepted")
	}
	if _, err := onlyNew.VerifyAgentPolicyEnvelope(policytest.Sign(t, bundle(newPub, now), newPriv, &oldML), now, 0); err == nil {
		t.Fatal("removed ML-DSA key still accepted")
	}
}

func TestNewPolicyTrustValidation(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := protocol.NewPolicyTrust(protocol.SignatureModeDual, []ed25519.PublicKey{pub}, nil); err == nil {
		t.Fatal("dual mode without ML-DSA key accepted")
	}
	if _, err := protocol.NewPolicyTrust(protocol.SignatureModeEd25519, nil, nil); err == nil {
		t.Fatal("no Ed25519 key accepted")
	}
	k44, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	if _, err := protocol.NewPolicyTrust(protocol.SignatureModeEd25519, []ed25519.PublicKey{pub}, []*mldsa.PublicKey{k44.PublicKey()}); err == nil {
		t.Fatal("ML-DSA-44 key accepted")
	}
	for in, want := range map[string]protocol.SignatureMode{"": protocol.SignatureModeEd25519, "ed25519": protocol.SignatureModeEd25519, "ED25519+MLDSA65": protocol.SignatureModeDual} {
		if got, err := protocol.ParseSignatureMode(in); err != nil || got != want {
			t.Errorf("ParseSignatureMode(%q) = %q, %v", in, got, err)
		}
	}
	k65 := policytest.NewMLKey(t)
	if _, err := protocol.NewPolicyTrust(protocol.SignatureModeEd25519, []ed25519.PublicKey{pub, pub}, nil); err == nil || !strings.Contains(err.Error(), "more than once") {
		t.Fatalf("duplicate Ed25519 key accepted: %v", err)
	}
	if _, err := protocol.NewPolicyTrust(protocol.SignatureModeDual, []ed25519.PublicKey{pub}, []*mldsa.PublicKey{k65.Pub, k65.Pub}); err == nil || !strings.Contains(err.Error(), "more than once") {
		t.Fatalf("duplicate ML-DSA key accepted: %v", err)
	}
	if _, err := protocol.ParseSignatureMode("mldsa65"); err == nil {
		t.Fatal("unknown mode accepted")
	}
}

func TestPolicySnapshotDualSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	k := policytest.NewMLKey(t)
	c := protocol.PolicyContent{Hosts: []protocol.PolicyHost{}, Rules: []protocol.PolicyRule{}}
	cd, _ := c.ContentDigest()
	snap := protocol.PolicySnapshot{SchemaVersion: protocol.PolicySchemaV1, NetworkID: "n", Revision: 1, KeyID: protocol.ExpectedKeyID(pub), ContentSHA256: cd, Content: c}
	payload, _ := json.Marshal(snap)
	edSig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))
	mlRaw, _ := k.Priv.Sign(nil, payload, &mldsa.Options{Context: protocol.MLDSA65ContextPolicyRevision})
	mlSig := base64.StdEncoding.EncodeToString(mlRaw)
	agentCtx, _ := k.Priv.Sign(nil, payload, &mldsa.Options{Context: protocol.MLDSA65ContextAgentPolicy})
	sum := sha256Hex(payload)
	dual := policytest.DualTrust(t, pub, k)
	if _, err := dual.VerifyPolicySnapshot(payload, sum, edSig, k.ID, mlSig); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][2]string{"missing": {k.ID, ""}, "wrong_context": {k.ID, base64.StdEncoding.EncodeToString(agentCtx)}, "unknown_key": {"00", mlSig}} {
		if _, err := dual.VerifyPolicySnapshot(payload, sum, edSig, args[0], args[1]); err == nil {
			t.Errorf("accepted %s ML-DSA revision signature", name)
		}
	}
	if _, err := dual.FloorOnly().VerifyPolicySnapshot(payload, sum, edSig, "", ""); err != nil {
		t.Fatalf("legacy revision rejected by floor trust: %v", err)
	}
	if _, err := dual.VerifyPolicySnapshot(payload, sum, base64.StdEncoding.EncodeToString(make([]byte, 64)), k.ID, mlSig); err == nil {
		t.Fatal("accepted wrong Ed25519 revision signature")
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
