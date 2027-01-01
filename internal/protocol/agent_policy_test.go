package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func signedAgentEnvelope(t *testing.T, priv ed25519.PrivateKey, b AgentPolicyBundle) AgentPolicyEnvelope {
	t.Helper()
	pc := PolicyContent{Hosts: b.Content.Hosts, Rules: b.Content.Rules}
	var err error
	b.PolicyContentSHA256, err = pc.ContentDigest()
	if err != nil {
		t.Fatal(err)
	}
	b.ContentSHA256, err = b.Content.ContentDigest()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return AgentPolicyEnvelope{PayloadJSON: raw, SHA256: hex.EncodeToString(sum[:]), SignatureEd25519: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, raw))}
}
func TestAgentPolicyEnvelopeSignatureAndRoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	b := AgentPolicyBundle{SchemaVersion: AgentPolicySchemaV1, AgentID: "gw-p", NetworkID: "net-p", PolicyRevision: 1, PolicyRevisionSHA256: strings.Repeat("a", 64), StateVersion: 1, IssuedAt: now.Format(time.RFC3339Nano), ValidUntil: now.Add(time.Hour).Format(time.RFC3339Nano), KeyID: ExpectedKeyID(pub), Enforcement: EnforcementDesiredOnly, Content: AgentPolicyContent{Hosts: []PolicyHost{}, AddressBindings: []PolicyAddressBinding{}, CIDRBindings: []PolicyCIDRBinding{}, Rules: []PolicyRule{}, MandatoryDenies: []PolicyMandatoryDeny{}}}
	env := signedAgentEnvelope(t, priv, b)
	wire, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	var decoded AgentPolicyEnvelope
	if err = json.Unmarshal(wire, &decoded); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded.PayloadJSON, env.PayloadJSON) {
		t.Fatal("payload bytes changed across JSON round trip")
	}
	if _, err = mustEd25519Trust(t, pub).VerifyAgentPolicyEnvelope(decoded, now, 0); err != nil {
		t.Fatal(err)
	}
	cases := map[string]AgentPolicyEnvelope{}
	mutate := env
	mutate.PayloadJSON = append([]byte(nil), env.PayloadJSON...)
	mutate.PayloadJSON[5] ^= 1
	cases["payload"] = mutate
	mutate = env
	mutate.SignatureEd25519 = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	cases["signature"] = mutate
	for label, v := range cases {
		if _, err := mustEd25519Trust(t, pub).VerifyAgentPolicyEnvelope(v, now, 0); err == nil {
			t.Fatalf("accepted %s tampering", label)
		}
	}
	for label, edit := range map[string]func(*AgentPolicyBundle){"key_id": func(b *AgentPolicyBundle) { b.KeyID = "wrong" }, "content": func(b *AgentPolicyBundle) { b.Content.Hosts = []PolicyHost{{ID: "other"}} }, "policy_content": func(b *AgentPolicyBundle) { b.PolicyContentSHA256 = "bad" }, "revision_digest": func(b *AgentPolicyBundle) { b.PolicyRevisionSHA256 = "" }, "expired": func(b *AgentPolicyBundle) { b.ValidUntil = now.Add(-time.Second).Format(time.RFC3339Nano) }, "future": func(b *AgentPolicyBundle) {
		b.IssuedAt = now.Add(time.Hour).Format(time.RFC3339Nano)
		b.ValidUntil = now.Add(2 * time.Hour).Format(time.RFC3339Nano)
	}} {
		var copyB AgentPolicyBundle
		if err := json.Unmarshal(env.PayloadJSON, &copyB); err != nil {
			t.Fatal(err)
		}
		edit(&copyB)
		raw, _ := json.Marshal(copyB)
		sum := sha256.Sum256(raw)
		bad := AgentPolicyEnvelope{PayloadJSON: raw, SHA256: hex.EncodeToString(sum[:]), SignatureEd25519: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, raw))}
		if _, err := mustEd25519Trust(t, pub).VerifyAgentPolicyEnvelope(bad, now, 0); err == nil {
			t.Fatalf("accepted %s", label)
		}
	}
}

func TestAgentHealthPolicyFieldsAreOptional(t *testing.T) {
	old := AgentHealth{AgentVersion: "0.4.2", ReportedAt: time.Unix(0, 0).UTC()}
	b, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"policy_revision", "policy_state_version", "policy_bundle_sha256", "policy_valid_until", "policy_status"} {
		if bytes.Contains(b, []byte(name)) {
			t.Fatalf("zero policy field %s changed old health JSON: %s", name, b)
		}
	}
	var decoded AgentHealth
	if err := json.Unmarshal([]byte(`{"agent_version":"0.4.2","reported_at":"1970-01-01T00:00:00Z"}`), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.PolicyStatus != "" || decoded.PolicyRevision != 0 {
		t.Fatalf("old health decoded incorrectly: %+v", decoded)
	}
}

func mustEd25519Trust(t testing.TB, pub ed25519.PublicKey) *PolicyTrust {
	t.Helper()
	tr, err := Ed25519Trust(pub)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}
