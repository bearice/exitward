package correlator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

// Gateway adapter health alerting.
//
// Each heartbeat's adapter statuses are compared with the last known state
// for that agent. An adapter that turns degraded or error and stays that
// way for healthAlertDelay raises one notification through the existing
// alert outbox (SMTP / webhooks), subject to notifications.min_severity:
// degraded is "medium", error is "high". A later escalation from degraded
// to error alerts again; recovery to ok re-arms the adapter. Reports older
// than healthAlertMaxAge (spool backlog replays) update state but never
// alert (age = server receive time minus reported_at; agent clocks are
// assumed NTP-synced to within that limit).
// The dedup key is bucketed by notifications.dedup_window_sec (default
// 1h), so a flapping adapter alerts at most once per window and status.
const (
	healthAlertDelay  = 2 * time.Minute
	healthAlertMaxAge = 15 * time.Minute
)

type adapterAlertState struct {
	Status  string
	Since   time.Time
	Alerted bool
}

func healthRank(status string) int {
	switch status {
	case "", "ok":
		return 0
	case "degraded":
		return 1
	default:
		return 2
	}
}

// pendingHealthState is the per-agent state computed inside a batch
// transaction; it is published to the engine only after the commit.
type pendingHealthState struct {
	agentID string
	state   map[string]adapterAlertState
}

// healthStateFor returns a copy of the agent's last known adapter states,
// seeding it from the stored heartbeat after a server restart. Seeded
// non-ok adapters count as already alerted so a restart does not re-alert.
func (e *Engine) healthStateFor(ctx context.Context, agent *authz.AgentPrincipal) (map[string]adapterAlertState, error) {
	e.healthMu.Lock()
	cur, ok := e.healthState[agent.AgentID]
	e.healthMu.Unlock()
	out := make(map[string]adapterAlertState, len(cur))
	if ok {
		for k, v := range cur {
			out[k] = v
		}
		return out, nil
	}
	agents, err := e.store.ListAgents(ctx, []string{agent.NetworkID})
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	for _, a := range agents {
		if a.ID != agent.AgentID {
			continue
		}
		var h protocol.AgentHealth
		if json.Unmarshal([]byte(a.HealthJSON), &h) != nil {
			break
		}
		for _, ad := range h.AdapterStatuses {
			if healthRank(ad.Status) > 0 {
				out[ad.Name] = adapterAlertState{Status: ad.Status, Since: a.LastHeartbeatAt, Alerted: true}
			}
		}
	}
	return out, nil
}

// trackAgentHealth enqueues alerts for adapters that turned unhealthy and
// returns the agent's new state for publishing after commit.
func (e *Engine) trackAgentHealth(ctx context.Context, agent *authz.AgentPrincipal, h *protocol.AgentHealth, now time.Time) (*pendingHealthState, error) {
	state, err := e.healthStateFor(ctx, agent)
	if err != nil {
		return nil, err
	}
	// Durations (the alert delay) are measured on the agent clock, which is
	// consistent within one agent. A report counts as fresh when server
	// receive time minus reported_at is at most healthAlertMaxAge, so spool
	// backlog replays never alert. This assumes the agent clock is within
	// 15 minutes of the server's (NTP); an agent clock further behind never
	// alerts, and health_summary shows a clock/backlog reason for it.
	at := h.ReportedAt
	if at.IsZero() {
		at = now
	}
	fresh := now.Sub(at) <= healthAlertMaxAge
	seen := make(map[string]bool, len(h.AdapterStatuses))
	for _, ad := range h.AdapterStatuses {
		seen[ad.Name] = true
		r := healthRank(ad.Status)
		prev, had := state[ad.Name]
		if r == 0 {
			delete(state, ad.Name)
			continue
		}
		if !had || r > healthRank(prev.Status) {
			prev = adapterAlertState{Status: ad.Status, Since: at}
		} else {
			prev.Status = ad.Status
		}
		if !prev.Alerted && fresh && at.Sub(prev.Since) >= healthAlertDelay {
			if err := e.enqueueHealthAlert(ctx, agent, ad, prev.Since, at); err != nil {
				return nil, err
			}
			prev.Alerted = true
		}
		state[ad.Name] = prev
	}
	// Adapters that disappeared from the report (disabled or the agent
	// restarted without them) re-arm.
	for name := range state {
		if !seen[name] {
			delete(state, name)
		}
	}
	return &pendingHealthState{agentID: agent.AgentID, state: state}, nil
}

func (e *Engine) publishHealthState(p *pendingHealthState) {
	if p == nil {
		return
	}
	e.healthMu.Lock()
	if e.healthState == nil {
		e.healthState = make(map[string]map[string]adapterAlertState)
	}
	e.healthState[p.agentID] = p.state
	e.healthMu.Unlock()
}

func (e *Engine) enqueueHealthAlert(ctx context.Context, agent *authz.AgentPrincipal, ad protocol.Adapter, since, at time.Time) error {
	severity := "medium"
	if healthRank(ad.Status) >= 2 {
		severity = "high"
	}
	if severityRank(severity) < severityRank(e.cfg.Notifications.MinSeverity) {
		return nil
	}
	window := int64(max(e.cfg.Notifications.DedupWindowSec, 60))
	dedupKey := fmt.Sprintf("agent_health:%s:%s:%s:%s:%d", agent.NetworkID, agent.AgentID, ad.Name, ad.Status, at.UTC().Unix()/window)
	name := agent.Name
	if name == "" {
		name = agent.AgentID
	}
	title := fmt.Sprintf("[Exitward][%s] gateway %s: %s is %s", strings.ToUpper(severity), name, ad.Name, ad.Status)
	var b strings.Builder
	fmt.Fprintf(&b, "Network: %s\nGateway: %s (%s)\nAdapter: %s\nStatus: %s (since %s)\n",
		agent.NetworkID, name, agent.AgentID, ad.Name, ad.Status, since.UTC().Format(time.RFC3339))
	if ad.Reason != "" {
		fmt.Fprintf(&b, "Reason: %s\n", ad.Reason)
	}
	if ad.LastError != "" {
		fmt.Fprintf(&b, "Last error: %s\n", ad.LastError)
	}
	if ad.LastEventAt != nil {
		fmt.Fprintf(&b, "Last event: %s\n", ad.LastEventAt.UTC().Format(time.RFC3339))
	} else {
		b.WriteString("Last event: none reported\n")
	}
	fmt.Fprintf(&b, "Events read: %d\n", ad.EventsRead)
	_, err := e.store.EnqueueAlert(ctx, store.AlertOutboxRecord{
		NetworkID:   agent.NetworkID,
		DedupKey:    dedupKey,
		Severity:    severity,
		Title:       title,
		Body:        b.String(),
		NextAttempt: time.Now().UTC(),
	})
	return err
}
