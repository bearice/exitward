package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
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

// DecodeAlertControlSnapshot strictly decodes and validates an agent pull
// response before anything is applied. It requires an explicit JSON array
// "filters" (an empty array is a valid, intentional clear; a missing field or
// null is rejected), a non-empty network_id, a lowercase hex sha256 equal to
// the canonical digest of filters, an etag equal to the quoted digest, and
// the HTTP ETag response header (headerETag) to advertise that same etag.
func DecodeAlertControlSnapshot(body []byte, headerETag string) (*AlertControlSnapshot, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("decode alert-control: %w", err)
	}
	fr, ok := raw["filters"]
	if !ok {
		return nil, errors.New("alert-control: missing filters array")
	}
	if t := bytes.TrimSpace(fr); len(t) == 0 || t[0] != '[' {
		return nil, errors.New("alert-control: filters must be a JSON array")
	}
	var snap AlertControlSnapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		return nil, fmt.Errorf("decode alert-control: %w", err)
	}
	if snap.Filters == nil {
		snap.Filters = []AlertControlFilter{}
	}
	if strings.TrimSpace(snap.NetworkID) == "" {
		return nil, errors.New("alert-control: missing network_id")
	}
	if len(snap.SHA256) != 64 || strings.ToLower(snap.SHA256) != snap.SHA256 {
		return nil, errors.New("alert-control: missing or malformed sha256")
	}
	if _, err := hex.DecodeString(snap.SHA256); err != nil {
		return nil, errors.New("alert-control: malformed sha256")
	}
	if digest := AlertFiltersDigest(snap.Filters); digest != snap.SHA256 {
		return nil, fmt.Errorf("alert-control digest mismatch (got %s, server %s)", digest, snap.SHA256)
	}
	want := `"` + snap.SHA256 + `"`
	if snap.ETag != want {
		return nil, errors.New("alert-control: etag does not match sha256")
	}
	if strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(headerETag), "W/")) != want {
		return nil, errors.New("alert-control: ETag header missing or does not match the snapshot")
	}
	return &snap, nil
}
