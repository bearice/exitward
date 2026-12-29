package store

import (
	"fmt"
	"sync"
	"time"
)

// Orphan unknown-* GC bounds: each PruneRetention run inspects at most
// OrphanGCPageSize*OrphanGCMaxPages candidate hosts (oldest first, resuming
// from a cursor) within OrphanGCBudget, so a large population of referenced
// provisional hosts never turns pruning into an unbounded scan.
const (
	OrphanGCPageSize = 500
	OrphanGCMaxPages = 4
	OrphanGCBudget   = 2 * time.Second
)

// GCCursor is the resumable (updated_at, network_id, id) position of the
// orphan host scan. The zero value starts from the oldest candidate.
type GCCursor struct {
	mu        sync.Mutex
	UpdatedAt time.Time
	NetworkID string
	ID        string
}

func (c *GCCursor) Load() (time.Time, string, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.UpdatedAt, c.NetworkID, c.ID
}

func (c *GCCursor) Store(at time.Time, networkID, id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.UpdatedAt, c.NetworkID, c.ID = at, networkID, id
}

// OrphanHostRefsClause returns the "no remaining references" predicate for the
// host identified by the given network/id SQL expressions.
func OrphanHostRefsClause(netExpr, idExpr string) string {
	return fmt.Sprintf(`NOT EXISTS (SELECT 1 FROM host_address_bindings b WHERE b.network_id = %[1]s AND b.host_id = %[2]s AND b.valid_to IS NULL)
		AND NOT EXISTS (SELECT 1 FROM egress_baselines x WHERE x.network_id = %[1]s AND x.host_id = %[2]s)
		AND NOT EXISTS (SELECT 1 FROM flow_summaries x WHERE x.network_id = %[1]s AND x.host_id = %[2]s)
		AND NOT EXISTS (SELECT 1 FROM review_items x WHERE x.network_id = %[1]s AND x.host_id = %[2]s)
		AND NOT EXISTS (SELECT 1 FROM external_signals x WHERE x.network_id = %[1]s AND x.host_id = %[2]s)
		AND NOT EXISTS (SELECT 1 FROM dns_observations x WHERE x.network_id = %[1]s AND x.host_id = %[2]s)
		AND NOT EXISTS (SELECT 1 FROM policy_rules x WHERE x.network_id = %[1]s AND x.scope_type = 'host' AND x.scope_id = %[2]s)
		AND NOT EXISTS (SELECT 1 FROM signal_suppressions x WHERE x.network_id = %[1]s AND x.scope_type = 'host' AND x.scope_id = %[2]s)
		AND NOT EXISTS (SELECT 1 FROM flow_exemptions x WHERE x.network_id = %[1]s AND x.scope_type = 'host' AND x.scope_id = %[2]s)
		AND NOT EXISTS (SELECT 1 FROM host_cidr_bindings x WHERE x.network_id = %[1]s AND x.host_id = %[2]s)
		AND NOT EXISTS (SELECT 1 FROM host_mac_aliases x WHERE x.network_id = %[1]s AND x.host_id = %[2]s AND x.source <> 'merge')`, netExpr, idExpr)
}
