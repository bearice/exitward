package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"time"
)

const AgentPolicySchemaV1 = "exitward.agent_policy.v1"

type AgentPolicyEnvelope struct {
	PayloadJSON      json.RawMessage `json:"payload_json"`
	SHA256           string          `json:"sha256"`
	SignatureEd25519 string          `json:"signature_ed25519"`
	// SignatureMLDSA65 is a base64 ML-DSA-65 signature (context
	// MLDSA65ContextAgentPolicy) over the same payload_json bytes, and
	// MLDSA65KeyID names the signing key. Both live outside payload_json so
	// v0.14.0 verifiers, which require canonical payload bytes, keep
	// accepting the bundle; omitempty keeps legacy envelopes byte-identical
	// for v0.14.0 nft-helpers, which reject unknown fields.
	SignatureMLDSA65 string `json:"signature_mldsa65,omitempty"`
	MLDSA65KeyID     string `json:"mldsa65_key_id,omitempty"`
}

// WithoutMLDSA65 returns the envelope as a v0.14.0 peer understands it.
func (e AgentPolicyEnvelope) WithoutMLDSA65() AgentPolicyEnvelope {
	e.SignatureMLDSA65, e.MLDSA65KeyID = "", ""
	return e
}

// HasMLDSA65 reports whether the envelope carries ML-DSA-65 fields.
func (e AgentPolicyEnvelope) HasMLDSA65() bool {
	return e.SignatureMLDSA65 != "" || e.MLDSA65KeyID != ""
}

type AgentPolicyBundle struct {
	SchemaVersion  string `json:"schema_version"`
	AgentID        string `json:"agent_id"`
	NetworkID      string `json:"network_id"`
	PolicyRevision int64  `json:"policy_revision"`
	StateVersion   int64  `json:"state_version"`
	// PolicyRevisionSHA256 names the immutable signed revision. The live content
	// can change between revisions when ingest discovers an observe-mode host.
	PolicyRevisionSHA256 string             `json:"policy_revision_sha256"`
	PolicyContentSHA256  string             `json:"policy_content_sha256"`
	ContentSHA256        string             `json:"content_sha256"`
	IssuedAt             string             `json:"issued_at"`
	ValidUntil           string             `json:"valid_until"`
	KeyID                string             `json:"key_id"`
	Enforcement          string             `json:"enforcement"`
	Content              AgentPolicyContent `json:"content"`
}

type AgentPolicyContent struct {
	Hosts           []PolicyHost           `json:"hosts"`
	AddressBindings []PolicyAddressBinding `json:"address_bindings"`
	CIDRBindings    []PolicyCIDRBinding    `json:"cidr_bindings"`
	Rules           []PolicyRule           `json:"rules"`
	MandatoryDenies []PolicyMandatoryDeny  `json:"mandatory_denies"`
}

type PolicyAddressBinding struct {
	HostID string `json:"host_id"`
	IP     string `json:"ip"`
	Source string `json:"source"`
}
type PolicyCIDRBinding struct {
	HostID string `json:"host_id"`
	CIDR   string `json:"cidr"`
}
type PolicyMandatoryDeny struct {
	RuleID    string `json:"rule_id"`
	ScopeType string `json:"scope_type"`
	ScopeID   string `json:"scope_id"`
	MatchType string `json:"match_type"`
	Pattern   string `json:"pattern"`
	L4Proto   string `json:"l4_proto"`
	DstPort   int    `json:"dst_port"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

func (c AgentPolicyContent) ContentDigest() (string, error) {
	if c.Hosts == nil {
		c.Hosts = []PolicyHost{}
	}
	if c.AddressBindings == nil {
		c.AddressBindings = []PolicyAddressBinding{}
	}
	if c.CIDRBindings == nil {
		c.CIDRBindings = []PolicyCIDRBinding{}
	}
	if c.Rules == nil {
		c.Rules = []PolicyRule{}
	}
	if c.MandatoryDenies == nil {
		c.MandatoryDenies = []PolicyMandatoryDeny{}
	}
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func ExpectedKeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// VerifyAgentPolicyEnvelope is the one verification path for agent policy
// bundles. It checks the payload digest, the signatures required by the trust
// (each over the exact payload bytes), canonical form, content digests, the
// mandatory-deny projection and the validity window.
func (t *PolicyTrust) VerifyAgentPolicyEnvelope(env AgentPolicyEnvelope, now time.Time, maxClockSkew time.Duration) (*AgentPolicyBundle, error) {
	b, _, err := t.VerifyAgentPolicyEnvelopeDetail(env, now, maxClockSkew)
	return b, err
}

// VerifyAgentPolicyEnvelopeDetail also reports which pinned keys verified.
func (t *PolicyTrust) VerifyAgentPolicyEnvelopeDetail(env AgentPolicyEnvelope, now time.Time, maxClockSkew time.Duration) (*AgentPolicyBundle, SignatureCheck, error) {
	var chk SignatureCheck
	if t == nil {
		return nil, chk, errors.New("no policy trust configured")
	}
	sum := sha256.Sum256(env.PayloadJSON)
	if hex.EncodeToString(sum[:]) != env.SHA256 {
		return nil, chk, errors.New("agent policy payload sha256 mismatch")
	}
	var kid struct {
		KeyID string `json:"key_id"`
	}
	if err := json.Unmarshal(env.PayloadJSON, &kid); err != nil {
		return nil, chk, fmt.Errorf("decode bundle: %w", err)
	}
	chk, err := t.VerifySignatures(env.PayloadJSON, kid.KeyID, env.SignatureEd25519, env.MLDSA65KeyID, env.SignatureMLDSA65, MLDSA65ContextAgentPolicy)
	if err != nil {
		return nil, chk, fmt.Errorf("agent policy signature verification failed: %w", err)
	}
	b, err := checkAgentPolicyPayload(env.PayloadJSON, chk.Ed25519KeyID, now, maxClockSkew)
	return b, chk, err
}

func checkAgentPolicyPayload(payload []byte, keyID string, now time.Time, maxClockSkew time.Duration) (*AgentPolicyBundle, error) {
	var b AgentPolicyBundle
	if err := json.Unmarshal(payload, &b); err != nil {
		return nil, fmt.Errorf("decode bundle: %w", err)
	}
	canonical, err := json.Marshal(b)
	if err != nil || !bytes.Equal(canonical, payload) {
		return nil, errors.New("agent policy payload is not canonical JSON")
	}
	if b.AgentID == "" || b.NetworkID == "" {
		return nil, errors.New("agent policy identity missing")
	}
	if b.Content.Hosts == nil || b.Content.AddressBindings == nil || b.Content.CIDRBindings == nil || b.Content.Rules == nil || b.Content.MandatoryDenies == nil {
		return nil, errors.New("agent policy content arrays must be present")
	}
	if b.KeyID != keyID {
		return nil, errors.New("agent policy key_id mismatch")
	}
	if b.SchemaVersion != AgentPolicySchemaV1 {
		return nil, fmt.Errorf("unsupported agent policy schema %q", b.SchemaVersion)
	}
	if b.Enforcement != EnforcementDesiredOnly {
		return nil, errors.New("unsupported enforcement mode")
	}
	if b.PolicyRevision < 0 || b.StateVersion < 0 || (b.PolicyRevision > 0 && b.PolicyRevisionSHA256 == "") {
		return nil, errors.New("invalid revision metadata")
	}
	pc := PolicyContent{Hosts: b.Content.Hosts, Rules: b.Content.Rules}
	d, err := pc.ContentDigest()
	if err != nil {
		return nil, err
	}
	if d != b.PolicyContentSHA256 {
		return nil, errors.New("policy content digest mismatch")
	}
	d, err = b.Content.ContentDigest()
	if err != nil {
		return nil, err
	}
	if d != b.ContentSHA256 {
		return nil, errors.New("agent policy content digest mismatch")
	}
	denies := make([]PolicyMandatoryDeny, 0)
	for _, r := range b.Content.Rules {
		if r.Action == "deny" {
			denies = append(denies, PolicyMandatoryDeny{RuleID: r.ID, ScopeType: r.ScopeType, ScopeID: r.ScopeID, MatchType: r.MatchType, Pattern: r.Pattern, L4Proto: r.L4Proto, DstPort: r.DstPort, ExpiresAt: r.ExpiresAt})
		}
	}
	sort.Slice(denies, func(i, j int) bool { return denies[i].RuleID < denies[j].RuleID })
	if !reflect.DeepEqual(denies, b.Content.MandatoryDenies) {
		return nil, errors.New("mandatory deny projection mismatch")
	}
	issued, err := time.Parse(time.RFC3339Nano, b.IssuedAt)
	if err != nil {
		return nil, fmt.Errorf("invalid issued_at: %w", err)
	}
	until, err := time.Parse(time.RFC3339Nano, b.ValidUntil)
	if err != nil {
		return nil, fmt.Errorf("invalid valid_until: %w", err)
	}
	if !until.After(issued) || !until.After(now) || issued.After(now.Add(maxClockSkew)) {
		return nil, errors.New("agent policy validity window rejected")
	}
	return &b, nil
}
