package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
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

func VerifyAgentPolicyEnvelope(pub ed25519.PublicKey, env AgentPolicyEnvelope, now time.Time, maxClockSkew time.Duration) (*AgentPolicyBundle, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("invalid ed25519 public key size")
	}
	sum := sha256.Sum256(env.PayloadJSON)
	if hex.EncodeToString(sum[:]) != env.SHA256 {
		return nil, errors.New("agent policy payload sha256 mismatch")
	}
	sig, err := base64.StdEncoding.DecodeString(env.SignatureEd25519)
	if err != nil {
		return nil, fmt.Errorf("decode signature: %w", err)
	}
	if !ed25519.Verify(pub, env.PayloadJSON, sig) {
		return nil, errors.New("agent policy signature verification failed")
	}
	var b AgentPolicyBundle
	if err := json.Unmarshal(env.PayloadJSON, &b); err != nil {
		return nil, fmt.Errorf("decode bundle: %w", err)
	}
	canonical, err := json.Marshal(b)
	if err != nil || !bytes.Equal(canonical, env.PayloadJSON) {
		return nil, errors.New("agent policy payload is not canonical JSON")
	}
	if b.AgentID == "" || b.NetworkID == "" {
		return nil, errors.New("agent policy identity missing")
	}
	if b.Content.Hosts == nil || b.Content.AddressBindings == nil || b.Content.CIDRBindings == nil || b.Content.Rules == nil || b.Content.MandatoryDenies == nil {
		return nil, errors.New("agent policy content arrays must be present")
	}
	if b.KeyID != ExpectedKeyID(pub) {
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
