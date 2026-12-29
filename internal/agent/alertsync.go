package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/protocol"
)

// maxAlertControlBody bounds the alert-control response the agent will read.
const maxAlertControlBody = 4 << 20

// AlertSyncer periodically pulls the network's server-managed alert filters
// (GET /api/v1/agent/alert-control, agent bearer token) and hot-swaps them
// into an AlertController. A failed or invalid pull keeps the previous rules.
type AlertSyncer struct {
	client   *http.Client
	endpoint string
	token    string
	ctl      *AlertController

	etag    string
	sha     string
	network string
	synced  bool
}

// NewAlertSyncer builds a syncer for serverURL (the agent's server_url).
func NewAlertSyncer(client *http.Client, serverURL, token string, ctl *AlertController) *AlertSyncer {
	return &AlertSyncer{client: client, endpoint: strings.TrimRight(serverURL, "/") + "/api/v1/agent/alert-control", token: token, ctl: ctl}
}

// SHA256 returns the digest of the currently applied server filter set.
func (s *AlertSyncer) SHA256() string { return s.sha }

// SyncOnce performs one conditional pull. changed reports whether a new rule
// set was applied.
func (s *AlertSyncer) SyncOnce(ctx context.Context) (changed bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.endpoint, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Accept", "application/json")
	if s.etag != "" {
		req.Header.Set("If-None-Match", s.etag)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return false, nil
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return false, fmt.Errorf("alert-control pull: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAlertControlBody+1))
	if err != nil {
		return false, err
	}
	if len(body) > maxAlertControlBody {
		return false, errors.New("alert-control response too large")
	}
	// Validate the complete envelope (explicit filters array, network,
	// digest, ETag) before touching either the rule set or the conditional
	// request state, so a truncated/empty object never clears filters.
	snap, err := protocol.DecodeAlertControlSnapshot(body, resp.Header.Get("ETag"))
	if err != nil {
		return false, err
	}
	if s.network != "" && snap.NetworkID != s.network {
		return false, fmt.Errorf("alert-control network changed from %q to %q", s.network, snap.NetworkID)
	}
	digest := snap.SHA256
	if s.synced && digest == s.sha {
		s.etag = snap.ETag
		return false, nil
	}
	rules := make([]config.AlertFilterRule, 0, len(snap.Filters))
	for _, f := range snap.Filters {
		name := f.Name
		if name == "" {
			name = f.ID
		}
		rules = append(rules, config.AlertFilterRule{Name: name, Reason: f.Reason, Action: f.Action, SID: f.SID, SignatureExact: f.SignatureExact,
			DomainExact: f.DomainExact, DomainSuffix: f.DomainSuffix, SrcCIDRs: f.SrcCIDRs, DstPorts: f.DstPorts, L4Proto: f.L4Proto, WindowSec: f.WindowSec})
	}
	if err := s.ctl.SetServerFilters(rules); err != nil {
		return false, fmt.Errorf("apply server alert filters: %w", err)
	}
	s.etag, s.sha, s.synced, s.network = snap.ETag, digest, true, snap.NetworkID
	return true, nil
}

// Run polls every interval until ctx is done (first pull immediately).
func (s *AlertSyncer) Run(ctx context.Context, interval time.Duration, logger *slog.Logger) {
	if interval <= 0 {
		interval = config.DefaultAlertSyncIntervalSec * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		changed, err := s.SyncOnce(ctx)
		switch {
		case err != nil && ctx.Err() == nil:
			logger.Warn("alert-control sync failed; keeping previous rules", "err", err)
		case changed:
			logger.Info("alert-control rules updated from server", "server_rules", s.ctl.ServerFilterCount(), "sha256", s.sha)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
