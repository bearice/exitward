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
// alert; age is measured relative to the agent's own recent clock offset
// (see reportAge), not by comparing agent and server clocks directly.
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
	// consistent within one agent. Freshness is judged against the agent's
	// own recent clock offset, so an agent clock far behind or ahead of the
	// server still alerts, while spool backlog replays (much older than the
	// agent's newest reports) do not.
	at := h.ReportedAt
	if at.IsZero() {
		at = now
	}
	fresh := e.reportAge(agent.AgentID, at, now) <= healthAlertMaxAge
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

// skewState estimates an agent's clock offset (server receive time minus
// agent ReportedAt) for fresh reports.
type skewState struct {
	est          time.Duration
	pendingSince time.Time
	pendingMin   time.Duration
}

// healthSkewWindow is how long reports must consistently show a larger
// offset before the estimate moves up (e.g. after the agent clock stepped
// backwards).
const healthSkewWindow = 30 * time.Minute

// reportAge estimates how old a report is: its offset minus the agent's
// usual offset. Fresh reports carry the smallest offset, a spool backlog
// replay's offset is larger by its age, and the agent's absolute clock error
// cancels out. The estimate follows any smaller offset at once and moves up
// only after healthSkewWindow of consistently larger offsets, so a replay
// after an outage is still recognized as old. After a server restart the
// first report is its own baseline.
func (e *Engine) reportAge(agentID string, at, now time.Time) time.Duration {
	skew := now.Sub(at)
	e.healthMu.Lock()
	defer e.healthMu.Unlock()
	if e.healthSkew == nil {
		e.healthSkew = make(map[string]*skewState)
	}
	st, ok := e.healthSkew[agentID]
	if !ok {
		e.healthSkew[agentID] = &skewState{est: skew}
		return 0
	}
	if skew <= st.est {
		st.est, st.pendingSince = skew, time.Time{}
		return 0
	}
	if st.pendingSince.IsZero() {
		st.pendingSince, st.pendingMin = now, skew
	} else {
		st.pendingMin = min(st.pendingMin, skew)
	}
	if now.Sub(st.pendingSince) >= healthSkewWindow {
		st.est, st.pendingSince = st.pendingMin, time.Time{}
	}
	return skew - st.est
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
