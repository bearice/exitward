package protocol

// Wire types for the exitward-agent <-> exitward-nft-helper Unix-socket API.
// The helper never trusts the agent: POST /v1/stage carries the raw signed
// AgentPolicyEnvelope, which the helper verifies independently.

const (
	NFTHelperStatusPath = "/v1/status"
	NFTHelperStagePath  = "/v1/stage"
	NFTHelperCommitPath = "/v1/commit"
	// NFTHelperDNSAllowPath (Phase 4) feeds observed DNS answers into the
	// helper's dynamic FQDN allow sets. The helper re-evaluates every
	// observation against its own verified signed bundle.
	NFTHelperDNSAllowPath = "/v1/dns-allow"
	// NFTHelperDNSAllowMaxObservations / MaxAnswers bound one request.
	NFTHelperDNSAllowMaxObservations = 1024
	NFTHelperDNSAllowMaxAnswers      = 64
	// NFTHelperMaxBody bounds every helper request and response body.
	NFTHelperMaxBody = 16 << 20
)

type NFTHelperStatus struct {
	AppliedRevision     int64  `json:"applied_revision"`
	AppliedStateVersion int64  `json:"applied_state_version"`
	RulesetSHA256       string `json:"ruleset_sha256"`
	BundleSHA256        string `json:"bundle_sha256"`
	Mode                string `json:"mode"` // bootstrap | active | dry_run
	LastError           string `json:"last_error,omitempty"`
	// DNSAllowActive counts live dynamic dns_allow set elements (Phase 4).
	DNSAllowActive int `json:"dns_allow_active,omitempty"`
	// SignatureMode is the helper's own configured policy signature mode
	// ("ed25519" or "ed25519+mldsa65"). Empty from v0.14.0 helpers.
	SignatureMode string `json:"signature_mode,omitempty"`
	// MLDSA65Verified reports whether the applied bundle's ML-DSA-65
	// signature verifies against this helper's own pinned ML-DSA-65 keys. It
	// is computed in both signature modes, so the pin can be checked before
	// signature_mode requires it. nil while no signed bundle is applied
	// (bootstrap) and from older helpers.
	MLDSA65Verified *bool `json:"mldsa65_verified,omitempty"`
	// MLDSA65KeyID is the pinned ML-DSA-65 key that verified the applied
	// bundle; MLDSA65Error says why it did not.
	MLDSA65KeyID string `json:"mldsa65_key_id,omitempty"`
	MLDSA65Error string `json:"mldsa65_error,omitempty"`
	// TrustedMLDSA65KeyIDs lists the helper's pinned ML-DSA-65 key ids.
	TrustedMLDSA65KeyIDs []string `json:"trusted_mldsa65_key_ids,omitempty"`
	// LastRejection is the most recent stage or commit rejection (for
	// example a missing ML-DSA-65 signature); it is not cleared by a later
	// success, so a transient rejection stays visible. It is informational
	// only: the agent can overwrite it with any request the helper refuses
	// (for example an unknown stage_id), so it cannot be relied on to keep
	// an earlier signature or rollback rejection visible. Use Blocked and
	// BlockedReason for the helper's own stored-state errors.
	LastRejection string `json:"last_rejection,omitempty"`
	// MLDSA65FloorRevision is the revision of the helper's dual-signed
	// rollback floor: the newest committed bundle whose ML-DSA-65 signature
	// verified. Before switching to ed25519+mldsa65 it should equal
	// applied_revision.
	MLDSA65FloorRevision int64 `json:"mldsa65_floor_revision,omitempty"`
	// Blocked reports that the helper refuses every stage and commit because
	// one of its stored high-water marks (hwm_path or hwm_path.mldsa65) could
	// not be loaded; the policy already applied, if any, stays enforced.
	// BlockedReason names the file, the problem and how to recover. Both are
	// set only at helper start from the helper's own files and cannot be
	// changed over the socket. Absent from older helpers.
	Blocked       bool   `json:"blocked,omitempty"`
	BlockedReason string `json:"blocked_reason,omitempty"`
	// MLDSA65FloorIgnored is informational: the dual-signed floor file was
	// ignored at start because its ML-DSA-65 signature no longer verifies
	// (its key was unpinned). Nothing is blocked; the next bundle with a
	// valid ML-DSA-65 signature re-seeds the floor, which clears it.
	// Absent from older helpers.
	MLDSA65FloorIgnored string `json:"mldsa65_floor_ignored,omitempty"`
}

type NFTHelperStageResponse struct {
	StageID        string `json:"stage_id"`
	RulesetSHA256  string `json:"ruleset_sha256"`
	BundleSHA256   string `json:"bundle_sha256"`
	PolicyRevision int64  `json:"policy_revision"`
	StateVersion   int64  `json:"state_version"`
}

type NFTHelperCommitRequest struct {
	StageID       string `json:"stage_id"`
	RulesetSHA256 string `json:"ruleset_sha256"`
}

type NFTHelperError struct {
	Error string `json:"error"`
}

// NFTHelperDNSAllowRequest carries DNS observations (client, qname, A/AAAA
// answers). Nothing in it is trusted: it is only a hint about which
// (client, destination IP) pairs the helper should evaluate.
type NFTHelperDNSAllowRequest struct {
	Observations []NFTHelperDNSObservation `json:"observations"`
}

type NFTHelperDNSObservation struct {
	ClientIP string               `json:"client_ip"`
	QName    string               `json:"qname"`
	Answers  []NFTHelperDNSAnswer `json:"answers"`
}

type NFTHelperDNSAnswer struct {
	IP     string `json:"ip"`
	TTLSec int64  `json:"ttl_sec"`
}

// NFTHelperDNSAllowResponse reports what the helper did. Applied counts the
// set elements added or refreshed; Rejected counts answers the helper
// refused (unknown / non-enforced client, no matching allow rule, denied,
// non-public or local IP, family mismatch, set full). Disabled is set when
// dns_allow is off or no verified signed bundle is active (no-op).
type NFTHelperDNSAllowResponse struct {
	Applied  int    `json:"applied"`
	Rejected int    `json:"rejected"`
	Active   int    `json:"active"`
	Disabled string `json:"disabled,omitempty"`
}
