package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/bearice/exitward/internal/domain"
)

// FlowTimelineReadTimeout bounds one flow timeline read (GET /api/v1/flows,
// MCP get_flow_timeline) so a slow query on a large flow_summaries table can
// never wedge a request handler or hold a database connection indefinitely.
const FlowTimelineReadTimeout = 15 * time.Second

// FlowTimelineTargetColumns are the flow_summaries columns a domain
// timeline target matches, each backed by a (network_id, <col>, started_at
// DESC) index (idx_flows_domain from 0001, the sni / http_host indexes from
// 0012).
var FlowTimelineTargetColumns = []string{"matched_domain", "sni", "http_host"}

// FlowTimelineTarget returns the columns and the value a timeline target
// filter matches. An IP literal matches only dst_ip (canonical form) so the
// lookup is a single idx_flows_dst range walk; anything else is a domain and
// matches FlowTimelineTargetColumns. Never one OR across columns: that makes
// both SQLite and PostgreSQL scan every flow of the network.
func FlowTimelineTarget(target string) ([]string, string) {
	if addr, ok := domain.CanonicalIP(target); ok {
		return []string{"dst_ip"}, addr.String()
	}
	return FlowTimelineTargetColumns, target
}

// ErrReadTimeout reports that a bounded read exceeded its server-side timeout.
var ErrReadTimeout = errors.New("read timed out")

// FlowTimelineLister is the subset of Store needed by ListFlowTimelineBounded.
type FlowTimelineLister interface {
	ListFlowTimeline(ctx context.Context, q FlowTimelineQuery) ([]FlowSummaryRecord, error)
}

// ListFlowTimelineBounded runs ListFlowTimeline under a timeout (<= 0 means
// FlowTimelineReadTimeout). When the bound (not the caller's own context)
// expires, the error wraps ErrReadTimeout.
func ListFlowTimelineBounded(ctx context.Context, l FlowTimelineLister, q FlowTimelineQuery, timeout time.Duration) ([]FlowSummaryRecord, error) {
	if timeout <= 0 {
		timeout = FlowTimelineReadTimeout
	}
	bctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	flows, err := l.ListFlowTimeline(bctx, q)
	if err != nil && ctx.Err() == nil && errors.Is(bctx.Err(), context.DeadlineExceeded) {
		return nil, fmt.Errorf("%w: flow timeline query exceeded %s; narrow it with host_id or target", ErrReadTimeout, timeout)
	}
	return flows, err
}
