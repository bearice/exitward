package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// AlertControlFilter is one server-managed L2 alert filter as distributed to
// exitward-agent (GET /api/v1/agent/alert-control). Field semantics match
// config.AlertFilterRule.
type AlertControlFilter struct {
	ID             string   `json:"id"`
	Name           string   `json:"name,omitempty"`
	Reason         string   `json:"reason"`
	Action         string   `json:"action"`
	SID            int64    `json:"sid,omitempty"`
	SignatureExact string   `json:"signature_exact,omitempty"`
	DomainExact    string   `json:"domain_exact,omitempty"`
	DomainSuffix   string   `json:"domain_suffix,omitempty"`
	SrcCIDRs       []string `json:"src_cidrs,omitempty"`
	DstPorts       []int    `json:"dst_ports,omitempty"`
	L4Proto        string   `json:"l4_proto,omitempty"`
	WindowSec      int      `json:"window_sec,omitempty"`
}

// AlertControlSnapshot is the agent pull response. SHA256 covers the
// canonical JSON encoding of Filters (deterministic order: created_at, id),
// and ETag is its quoted form for If-None-Match revalidation.
type AlertControlSnapshot struct {
	NetworkID   string               `json:"network_id"`
	Filters     []AlertControlFilter `json:"filters"`
	SHA256      string               `json:"sha256"`
	ETag        string               `json:"etag"`
	GeneratedAt time.Time            `json:"generated_at"`
}

// AlertFiltersDigest returns the canonical SHA-256 hex of filters.
func AlertFiltersDigest(filters []AlertControlFilter) string {
	if filters == nil {
		filters = []AlertControlFilter{}
	}
	b, _ := json.Marshal(filters)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
