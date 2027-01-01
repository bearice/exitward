// Package gatewayhealth derives an operator-facing health summary from a
// stored gateway record (agents row + health_json), shared by the REST API
// and the MCP get_gateway_health tool. It is additive: the raw record and
// health_json are returned unchanged next to it.
package gatewayhealth

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

// Heartbeat age thresholds, matching the console's online/stale/offline
// badges. Heartbeat age is always measured from the server receive time
// (agents.last_heartbeat_at), never from the agent's reported_at. From
// StaleAfter on, reported adapter statuses are shown as "unknown" (with the
// last reported status kept in reported_status) because they no longer
// describe the present.
const (
	StaleAfter   = 2 * time.Minute
	OfflineAfter = 10 * time.Minute
	// ReportSkewLimit matches the server's alert freshness limit.
	ReportSkewLimit = 15 * time.Minute
)

// Adapter is one adapter's status with its reason.
type Adapter struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	// ReportedStatus is the status the agent last reported, set (and
	// Status is "unknown") when that report is too old to be current:
	// the heartbeat is stale or the gateway is lost.
	ReportedStatus string     `json:"reported_status,omitempty"`
	Reason         string     `json:"reason,omitempty"`
	LastError      string     `json:"last_error,omitempty"`
	LastEventAt    *time.Time `json:"last_event_at,omitempty"`
	Clients        *int       `json:"clients,omitempty"`
	EventsRead     int64      `json:"events_read"`
	// Counters are the adapter's informational counters as reported (for
	// example policy_sync signature_requires_mldsa65). Additive.
	Counters map[string]int64 `json:"counters,omitempty"`
}

// Summary is the derived gateway health.
type Summary struct {
	// Status is the worst of the adapter statuses and heartbeat freshness:
	// "ok" | "degraded" | "error".
	Status string `json:"status"`
	// Reasons lists why Status is not ok, one entry per problem.
	Reasons         []string `json:"reasons,omitempty"`
	HeartbeatAgeSec int64    `json:"heartbeat_age_sec"`
	// LastSeenAt is the server receive time of the latest heartbeat.
	LastSeenAt *time.Time `json:"last_seen_at,omitempty"`
	// Lost is true while the liveness monitor has declared the gateway lost
	// and no heartbeat has been received since. LostSince is the last
	// heartbeat received before the outage, LostDeclaredAt when the alert
	// was raised.
	Lost           bool                    `json:"lost"`
	LostSince      *time.Time              `json:"lost_since,omitempty"`
	LostDeclaredAt *time.Time              `json:"lost_declared_at,omitempty"`
	Capture        *protocol.CaptureHealth `json:"capture,omitempty"`
	Adapters       []Adapter               `json:"adapters,omitempty"`
}

// Gateway is a stored gateway record plus its derived summary.
type Gateway struct {
	store.AgentRecord
	HealthSummary Summary `json:"health_summary"`
}

func rank(s string) int {
	switch s {
	case "", "ok":
		return 0
	case "degraded":
		return 1
	default:
		return 2
	}
}

// Summarize derives the summary for rec at now. Health from agents that
// predate reasons falls back to last_error.
func Summarize(rec store.AgentRecord, now time.Time) Summary {
	sum := Summary{Status: "ok"}
	worsen := func(status, reason string) {
		if rank(status) > rank(sum.Status) {
			sum.Status = status
		}
		if reason != "" {
			sum.Reasons = append(sum.Reasons, reason)
		}
	}
	var age time.Duration
	if !rec.LastHeartbeatAt.IsZero() {
		seen := rec.LastHeartbeatAt
		sum.LastSeenAt = &seen
		age = now.Sub(rec.LastHeartbeatAt)
		if age < 0 {
			age = 0
		}
		sum.HeartbeatAgeSec = int64(age / time.Second)
		sum.Lost = IsLost(rec)
		switch {
		case sum.Lost:
			sum.LostSince = rec.LostLastHeartbeatAt
			sum.LostDeclaredAt = rec.LostAt
			worsen("error", fmt.Sprintf("gateway lost: no heartbeat received since %s (%s); adapter statuses are last reported, not current",
				rec.LastHeartbeatAt.UTC().Format(time.RFC3339), age.Round(time.Second)))
		case age >= OfflineAfter:
			worsen("error", fmt.Sprintf("no heartbeat for %s", age.Round(time.Second)))
		case age >= StaleAfter:
			worsen("degraded", fmt.Sprintf("no heartbeat for %s", age.Round(time.Second)))
		}
	}
	var h protocol.AgentHealth
	if rec.HealthJSON == "" || json.Unmarshal([]byte(rec.HealthJSON), &h) != nil {
		return sum
	}
	sum.Capture = h.Capture
	// The server only alerts on reports whose reported_at is within
	// ReportSkewLimit of the receive time; say so when it is not.
	if !h.ReportedAt.IsZero() && !rec.LastHeartbeatAt.IsZero() {
		switch d := rec.LastHeartbeatAt.Sub(h.ReportedAt); {
		case d > ReportSkewLimit:
			worsen("degraded", fmt.Sprintf("last health report is %s older than its receipt (agent clock behind or spool backlog replay); health alerts are suppressed", d.Round(time.Second)))
		case d < -ReportSkewLimit:
			worsen("degraded", fmt.Sprintf("agent clock is %s ahead of the server", (-d).Round(time.Second)))
		}
	}
	stale := sum.Lost || (!rec.LastHeartbeatAt.IsZero() && age >= StaleAfter)
	for _, a := range h.AdapterStatuses {
		ad := Adapter{Name: a.Name, Status: a.Status, Reason: a.Reason, LastError: a.LastError,
			LastEventAt: a.LastEventAt, Clients: a.Clients, EventsRead: a.EventsRead, Counters: a.Counters}
		if ad.Status == "" {
			ad.Status = "ok"
		}
		reported := ad.Status
		suffix := ""
		if stale {
			// A status from an agent that stopped reporting is history, not
			// the present: never let it read as currently ok.
			ad.ReportedStatus = reported
			ad.Status = "unknown"
			suffix = fmt.Sprintf(" (last reported %s ago)", age.Round(time.Second))
			if ad.Reason == "" {
				ad.Reason = fmt.Sprintf("no heartbeat for %s; last reported %s", age.Round(time.Second), reported)
			} else {
				ad.Reason = fmt.Sprintf("no heartbeat for %s; last reported %s: %s", age.Round(time.Second), reported, ad.Reason)
			}
		}
		sum.Adapters = append(sum.Adapters, ad)
		if rank(reported) == 0 {
			continue
		}
		why := a.Reason
		if why == "" {
			why = ad.LastError
		}
		if why == "" {
			why = "no reason reported"
		}
		worsen(reported, ad.Name+" "+reported+suffix+": "+why)
	}
	return sum
}

// IsLost reports whether rec is currently lost: the liveness monitor
// declared it lost and no heartbeat has been received since (compared by
// heartbeat count, not wall-clock time).
func IsLost(rec store.AgentRecord) bool {
	if rec.LostAt == nil {
		return false
	}
	return rec.LostHeartbeatSeq == nil || rec.HeartbeatSeq == *rec.LostHeartbeatSeq
}

// List wraps records with their summaries.
func List(recs []store.AgentRecord, now time.Time) []Gateway {
	out := make([]Gateway, 0, len(recs))
	for _, r := range recs {
		out = append(out, Gateway{AgentRecord: r, HealthSummary: Summarize(r, now)})
	}
	return out
}
