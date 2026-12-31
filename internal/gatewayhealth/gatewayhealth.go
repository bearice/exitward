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
// badges.
const (
	StaleAfter   = 2 * time.Minute
	OfflineAfter = 10 * time.Minute
	// ReportSkewLimit matches the server's alert freshness limit.
	ReportSkewLimit = 15 * time.Minute
)

// Adapter is one adapter's status with its reason.
type Adapter struct {
	Name        string     `json:"name"`
	Status      string     `json:"status"`
	Reason      string     `json:"reason,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	LastEventAt *time.Time `json:"last_event_at,omitempty"`
	Clients     *int       `json:"clients,omitempty"`
	EventsRead  int64      `json:"events_read"`
}

// Summary is the derived gateway health.
type Summary struct {
	// Status is the worst of the adapter statuses and heartbeat freshness:
	// "ok" | "degraded" | "error".
	Status string `json:"status"`
	// Reasons lists why Status is not ok, one entry per problem.
	Reasons         []string                `json:"reasons,omitempty"`
	HeartbeatAgeSec int64                   `json:"heartbeat_age_sec"`
	Capture         *protocol.CaptureHealth `json:"capture,omitempty"`
	Adapters        []Adapter               `json:"adapters,omitempty"`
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
	if !rec.LastHeartbeatAt.IsZero() {
		age := now.Sub(rec.LastHeartbeatAt)
		if age < 0 {
			age = 0
		}
		sum.HeartbeatAgeSec = int64(age / time.Second)
		switch {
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
	for _, a := range h.AdapterStatuses {
		ad := Adapter{Name: a.Name, Status: a.Status, Reason: a.Reason, LastError: a.LastError,
			LastEventAt: a.LastEventAt, Clients: a.Clients, EventsRead: a.EventsRead}
		if ad.Status == "" {
			ad.Status = "ok"
		}
		sum.Adapters = append(sum.Adapters, ad)
		if rank(ad.Status) == 0 {
			continue
		}
		why := ad.Reason
		if why == "" {
			why = ad.LastError
		}
		if why == "" {
			why = "no reason reported"
		}
		worsen(ad.Status, ad.Name+" "+ad.Status+": "+why)
	}
	return sum
}

// List wraps records with their summaries.
func List(recs []store.AgentRecord, now time.Time) []Gateway {
	out := make([]Gateway, 0, len(recs))
	for _, r := range recs {
		out = append(out, Gateway{AgentRecord: r, HealthSummary: Summarize(r, now)})
	}
	return out
}
