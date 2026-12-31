package gatewayhealth

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

// Gateway liveness (agent lost) alerting.
//
// Adapter health alerts are evaluated from the reports an agent sends, so
// they cannot fire when the agent process, its host or its path to the
// server is gone. The LivenessMonitor is the server-side, clock-driven
// complement: every CheckInterval it looks at agents.last_heartbeat_at (the
// server receive time of the latest batch carrying a health report) and
// declares a gateway lost once nothing has been received for LostAfter.
//
//   - LostAfter is 5 minutes: ten times the agent's default 30 s heartbeat
//     interval (spool.heartbeat_interval_sec), and well beyond an agent
//     restart or a lynx NixOS switch, which resume heartbeats within seconds
//     (the spool survives the restart and the agent retries every flush
//     interval).
//   - One alert per outage: the transition is a compare-and-set on
//     agents.lost_at (store.MarkAgentLost) committed together with the
//     outbox row, and the dedup key carries lost_at.
//   - Recovery: the first heartbeat received after the outage clears the
//     lost state on the next check and sends one resolution notice
//     (severity "info"; sent only when the lost alert itself passed
//     notifications.min_severity).
//   - Server restarts: nothing is declared lost until the server itself
//     has been up for LostAfter, so time the server was down is never
//     counted as agent silence. Persisted lost_at prevents a duplicate
//     alert for an outage already reported, and a recovery that happened
//     while the server was down is still announced.
//   - Only gateways that have sent at least one heartbeat (an agents row)
//     and whose credential is currently enrolled and not revoked are
//     checked. A lost gateway that is later unenrolled is cleared silently.
const (
	LostAfter     = 5 * time.Minute
	CheckInterval = 30 * time.Second
	// LostSeverity is the outbox severity of a lost alert.
	LostSeverity = "high"
	// RecoveredSeverity is the outbox severity of a recovery notice.
	RecoveredSeverity = "info"
)

// EnrolledAgents lists agent ID -> network ID for currently usable agent
// credentials (implemented by *authz.Authorizer).
type EnrolledAgents interface {
	EnrolledAgents() map[string]string
}

// LivenessMonitor raises lost / recovered notifications for gateways.
type LivenessMonitor struct {
	Store  store.Store
	Agents EnrolledAgents
	// MinSeverity is notifications.min_severity.
	MinSeverity string
	// LostAfter defaults to the package LostAfter.
	LostAfter time.Duration
	// StartedAt is when this server process started (startup grace).
	StartedAt time.Time
	Logger    *slog.Logger
}

// NewLivenessMonitor returns a monitor whose startup grace starts now.
func NewLivenessMonitor(st store.Store, agents EnrolledAgents, minSeverity string, logger *slog.Logger) *LivenessMonitor {
	return &LivenessMonitor{Store: st, Agents: agents, MinSeverity: minSeverity, LostAfter: LostAfter, StartedAt: time.Now().UTC(), Logger: logger}
}

// Run checks every CheckInterval until ctx is done.
func (m *LivenessMonitor) Run(ctx context.Context) {
	t := time.NewTicker(CheckInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if _, _, err := m.Check(ctx, now.UTC()); err != nil && ctx.Err() == nil {
				m.logger().Warn("gateway liveness check failed", "err", err)
			}
		}
	}
}

func (m *LivenessMonitor) logger() *slog.Logger {
	if m.Logger != nil {
		return m.Logger
	}
	return slog.Default()
}

func (m *LivenessMonitor) lostAfter() time.Duration {
	if m.LostAfter > 0 {
		return m.LostAfter
	}
	return LostAfter
}

func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

// notifies reports whether lost alerts pass notifications.min_severity.
func (m *LivenessMonitor) notifies() bool {
	return severityRank(LostSeverity) >= severityRank(m.MinSeverity)
}

// Check runs one liveness pass at now and returns how many gateways were
// newly declared lost and how many recovered.
func (m *LivenessMonitor) Check(ctx context.Context, now time.Time) (lost, recovered int, err error) {
	enrolled := m.Agents.EnrolledAgents()
	netSet := map[string]bool{}
	for _, n := range enrolled {
		netSet[n] = true
	}
	nets := make([]string, 0, len(netSet))
	for n := range netSet {
		nets = append(nets, n)
	}
	sort.Strings(nets)
	recs, err := m.Store.ListAgents(ctx, nets)
	if err != nil {
		return 0, 0, err
	}
	threshold := m.lostAfter()
	graceOver := now.Sub(m.StartedAt) >= threshold
	for _, rec := range recs {
		if net, ok := enrolled[rec.ID]; !ok || net != rec.NetworkID {
			// Never alert for gateways that are not (or no longer)
			// enrolled; drop a stale lost mark without notifying.
			if rec.LostAt != nil {
				if _, err := m.Store.ClearAgentLost(ctx, rec.ID, true); err != nil {
					return lost, recovered, err
				}
			}
			continue
		}
		if rec.LostAt != nil {
			if IsLost(rec) {
				continue
			}
			ok, err := m.recover(ctx, rec)
			if err != nil {
				return lost, recovered, err
			}
			if ok {
				recovered++
			}
			continue
		}
		if rec.LastHeartbeatAt.IsZero() || !graceOver || now.Sub(rec.LastHeartbeatAt) < threshold {
			continue
		}
		ok, err := m.declareLost(ctx, rec, now, threshold)
		if err != nil {
			return lost, recovered, err
		}
		if ok {
			lost++
		}
	}
	return lost, recovered, nil
}

func displayName(rec store.AgentRecord) string {
	if rec.Name != "" {
		return rec.Name
	}
	return rec.ID
}

func (m *LivenessMonitor) declareLost(ctx context.Context, rec store.AgentRecord, now time.Time, threshold time.Duration) (bool, error) {
	var marked bool
	err := m.Store.WithBatchTx(ctx, func(txCtx context.Context) error {
		var err error
		marked, err = m.Store.MarkAgentLost(txCtx, rec.ID, now.Add(-threshold), now)
		if err != nil || !marked || !m.notifies() {
			return err
		}
		_, err = m.Store.EnqueueAlert(txCtx, lostAlert(rec, now, threshold))
		return err
	})
	if err != nil || !marked {
		return false, err
	}
	m.logger().Warn("gateway lost: no heartbeat received", "agent_id", rec.ID, "network_id", rec.NetworkID,
		"last_heartbeat_at", rec.LastHeartbeatAt, "silent_for", now.Sub(rec.LastHeartbeatAt).Round(time.Second), "notified", m.notifies())
	return true, nil
}

func (m *LivenessMonitor) recover(ctx context.Context, rec store.AgentRecord) (bool, error) {
	var cleared bool
	err := m.Store.WithBatchTx(ctx, func(txCtx context.Context) error {
		var err error
		cleared, err = m.Store.ClearAgentLost(txCtx, rec.ID, false)
		if err != nil || !cleared || !m.notifies() {
			return err
		}
		_, err = m.Store.EnqueueAlert(txCtx, recoveredAlert(rec))
		return err
	})
	if err != nil || !cleared {
		return false, err
	}
	m.logger().Info("gateway recovered: heartbeat received again", "agent_id", rec.ID, "network_id", rec.NetworkID,
		"last_heartbeat_at", rec.LastHeartbeatAt, "lost_at", rec.LostAt)
	return true, nil
}

func lostAlert(rec store.AgentRecord, now time.Time, threshold time.Duration) store.AlertOutboxRecord {
	name := displayName(rec)
	silent := now.Sub(rec.LastHeartbeatAt).Round(time.Second)
	var b strings.Builder
	fmt.Fprintf(&b, "Network: %s\nGateway: %s (%s)\n", rec.NetworkID, name, rec.ID)
	fmt.Fprintf(&b, "Last heartbeat received by the server: %s (%s ago)\n", rec.LastHeartbeatAt.UTC().Format(time.RFC3339), silent)
	fmt.Fprintf(&b, "Lost threshold: %s without a heartbeat\n", threshold)
	b.WriteString("\nThe Exitward agent on this gateway has stopped reporting. The agent process, the gateway host or its network path to the Exitward server may be down. Until it reports again its capture, enforcement and adapter health are unknown, and adapter health alerts cannot fire.\n")
	var h protocol.AgentHealth
	if json.Unmarshal([]byte(rec.HealthJSON), &h) == nil && len(h.AdapterStatuses) > 0 {
		b.WriteString("\nAdapter statuses last reported:\n")
		for _, ad := range h.AdapterStatuses {
			st := ad.Status
			if st == "" {
				st = "ok"
			}
			fmt.Fprintf(&b, "  %s: %s\n", ad.Name, st)
		}
	}
	b.WriteString("\nIf this gateway is also the network's internet router, this notice may only be delivered after it recovers.\n")
	return store.AlertOutboxRecord{
		NetworkID:   rec.NetworkID,
		DedupKey:    fmt.Sprintf("agent_lost:%s:%s:%d", rec.NetworkID, rec.ID, now.UTC().UnixMicro()),
		Severity:    LostSeverity,
		Title:       fmt.Sprintf("[Exitward][%s] gateway %s lost: no heartbeat for %s", strings.ToUpper(LostSeverity), name, silent),
		Body:        b.String(),
		NextAttempt: time.Now().UTC(),
	}
}

func recoveredAlert(rec store.AgentRecord) store.AlertOutboxRecord {
	name := displayName(rec)
	var lostAt, before time.Time
	if rec.LostAt != nil {
		lostAt = *rec.LostAt
	}
	if rec.LostLastHeartbeatAt != nil {
		before = *rec.LostLastHeartbeatAt
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Network: %s\nGateway: %s (%s)\n", rec.NetworkID, name, rec.ID)
	if !before.IsZero() {
		fmt.Fprintf(&b, "Last heartbeat before the outage: %s\n", before.UTC().Format(time.RFC3339))
	}
	if !lostAt.IsZero() {
		fmt.Fprintf(&b, "Declared lost at: %s\n", lostAt.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(&b, "Heartbeat received again by: %s\n", rec.LastHeartbeatAt.UTC().Format(time.RFC3339))
	outage := ""
	if !before.IsZero() {
		d := rec.LastHeartbeatAt.Sub(before).Round(time.Minute)
		fmt.Fprintf(&b, "Silent for about: %s\n", d)
		outage = fmt.Sprintf(" after about %s", d)
	}
	b.WriteString("\nAdapter health is evaluated again from the agent's reports. A spool backlog collected during the outage is replayed without raising adapter health alerts.\n")
	key := int64(0)
	if !lostAt.IsZero() {
		key = lostAt.UTC().UnixMicro()
	}
	return store.AlertOutboxRecord{
		NetworkID:   rec.NetworkID,
		DedupKey:    fmt.Sprintf("agent_recovered:%s:%s:%d", rec.NetworkID, rec.ID, key),
		Severity:    RecoveredSeverity,
		Title:       fmt.Sprintf("[Exitward][RESOLVED] gateway %s is reporting again%s", name, outage),
		Body:        b.String(),
		NextAttempt: time.Now().UTC(),
	}
}
