package protocol

// Wire types for the exitward-agent <-> exitward-nft-helper Unix-socket API.
// The helper never trusts the agent: POST /v1/stage carries the raw signed
// AgentPolicyEnvelope, which the helper verifies independently.

const (
	NFTHelperStatusPath = "/v1/status"
	NFTHelperStagePath  = "/v1/stage"
	NFTHelperCommitPath = "/v1/commit"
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
