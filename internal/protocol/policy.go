package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// PolicySchemaV1 identifies the signed desired-policy snapshot format.
const PolicySchemaV1 = "exitward.policy.v1"

// EnforcementDesiredOnly marks Phase 2 snapshots: they describe desired policy
// only; data-plane enforcement activates in Phase 3.
const EnforcementDesiredOnly = "desired_only"

// PolicySnapshot is the canonical, Ed25519 (+ ML-DSA-65) signed desired-policy revision.
// Field order is fixed by the struct definition and slices are sorted by the
// producer, so encoding/json yields a deterministic byte sequence.
type PolicySnapshot struct {
	SchemaVersion string        `json:"schema_version"`
	NetworkID     string        `json:"network_id"`
	Revision      int64         `json:"revision"`
	StateVersion  int64         `json:"state_version"`
	IssuedAt      string        `json:"issued_at"`
	ValidUntil    string        `json:"valid_until"`
	KeyID         string        `json:"key_id"`
	Enforcement   string        `json:"enforcement"`
	ContentSHA256 string        `json:"content_sha256"`
	Content       PolicyContent `json:"content"`
}

// PolicyContent is the effective-policy body. Its digest decides whether a
// mutation actually changed effective policy (no spurious revisions).
type PolicyContent struct {
	Hosts []PolicyHost `json:"hosts"`
	Rules []PolicyRule `json:"rules"`
}

type PolicyHost struct {
	ID        string `json:"id"`
	Role      string `json:"role"`
	Mode      string `json:"mode"`
	Protected bool   `json:"protected"`
	// L7Inspect is the per-host optional TPROXY inspection selector ("" =
	// inherit the gateway default, "none", "tls_sni"). omitempty keeps the
	// canonical encoding (and every existing digest) unchanged when unset.
	L7Inspect string `json:"l7_inspect,omitempty"`
}

type PolicyRule struct {
	ID        string `json:"id"`
	ScopeType string `json:"scope_type"`
	ScopeID   string `json:"scope_id"`
	Action    string `json:"action"`
	MatchType string `json:"match_type"`
	Pattern   string `json:"pattern"`
	L4Proto   string `json:"l4_proto"`
	DstPort   int    `json:"dst_port"`
	Kind      string `json:"kind"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

// ContentDigest returns the hex SHA-256 of the canonical content encoding.
func (c PolicyContent) ContentDigest() (string, error) {
	if c.Hosts == nil {
		c.Hosts = []PolicyHost{}
	}
	if c.Rules == nil {
		c.Rules = []PolicyRule{}
	}
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// VerifyPolicySnapshot checks the payload digest, the signatures required by
// the trust (Ed25519 selected by the payload key_id; ML-DSA-65 with context
// MLDSA65ContextPolicyRevision, selected by mlKeyID) over the exact payload
// bytes, and the embedded content digest. It returns the decoded snapshot only
// when every check passes.
func (t *PolicyTrust) VerifyPolicySnapshot(payloadJSON []byte, sha256Hex, signatureB64, mlKeyID, mlSignatureB64 string) (*PolicySnapshot, error) {
	if t == nil {
		return nil, errors.New("no policy trust configured")
	}
	sum := sha256.Sum256(payloadJSON)
	if hex.EncodeToString(sum[:]) != sha256Hex {
		return nil, errors.New("policy snapshot sha256 mismatch")
	}
	var snap PolicySnapshot
	if err := json.Unmarshal(payloadJSON, &snap); err != nil {
		return nil, fmt.Errorf("decode snapshot: %w", err)
	}
	if _, err := t.VerifySignatures(payloadJSON, snap.KeyID, signatureB64, mlKeyID, mlSignatureB64, MLDSA65ContextPolicyRevision); err != nil {
		return nil, fmt.Errorf("policy snapshot signature verification failed: %w", err)
	}
	if snap.SchemaVersion != PolicySchemaV1 {
		return nil, fmt.Errorf("unsupported policy schema %q", snap.SchemaVersion)
	}
	cd, err := snap.Content.ContentDigest()
	if err != nil {
		return nil, err
	}
	if cd != snap.ContentSHA256 {
		return nil, errors.New("policy snapshot content digest mismatch")
	}
	return &snap, nil
}
