package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/protocol"
)

// EnvelopeSource yields the current verified signed policy envelope.
type EnvelopeSource interface {
	CurrentEnvelope() (protocol.AgentPolicyEnvelope, bool)
}

// NFTClient relays verified signed policy envelopes to exitward-nft-helper
// over its Unix socket using two-phase stage -> commit. The helper verifies
// every envelope independently; the agent is not trusted for enforcement.
type NFTClient struct {
	http *http.Client

	mu        sync.RWMutex
	status    string
	lastError string
	installed int64
	acked     int64

	evictor *FlowEvictor
}

// SetEvictor enables Phase 3D active eviction after every applied
// generation (nil disables it).
func (c *NFTClient) SetEvictor(e *FlowEvictor) { c.evictor = e }

func NewNFTClient(cfg config.EnforcementConfig) *NFTClient {
	socket := cfg.HelperSocket
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
		DisableCompression: true,
		MaxIdleConns:       1,
		IdleConnTimeout:    30 * time.Second,
	}
	return &NFTClient{
		http:   &http.Client{Transport: tr, Timeout: time.Duration(cfg.TimeoutSec) * time.Second},
		status: "degraded",
	}
}

// helperURL uses a fixed placeholder authority; the transport always dials the socket.
func helperURL(path string) string { return "http://nft-helper" + path }

func (c *NFTClient) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		if len(raw) > protocol.NFTHelperMaxBody {
			return errors.New("nft helper request too large")
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, helperURL(path), rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, protocol.NFTHelperMaxBody+1))
	if err != nil {
		return err
	}
	if len(raw) > protocol.NFTHelperMaxBody {
		return errors.New("nft helper response too large")
	}
	if resp.StatusCode != http.StatusOK {
		var e protocol.NFTHelperError
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			return fmt.Errorf("nft helper %s: HTTP %d: %s", path, resp.StatusCode, e.Error)
		}
		return fmt.Errorf("nft helper %s: HTTP %d", path, resp.StatusCode)
	}
	return json.Unmarshal(raw, out)
}

// HelperStatus fetches GET /v1/status.
func (c *NFTClient) HelperStatus(ctx context.Context) (*protocol.NFTHelperStatus, error) {
	var st protocol.NFTHelperStatus
	if err := c.do(ctx, http.MethodGet, protocol.NFTHelperStatusPath, nil, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// Stage sends env to the helper's /v1/stage and checks the helper staged
// exactly this bundle. Nothing is applied until Commit.
func (c *NFTClient) Stage(ctx context.Context, env protocol.AgentPolicyEnvelope) (*protocol.NFTHelperStageResponse, error) {
	var stage protocol.NFTHelperStageResponse
	if err := c.do(ctx, http.MethodPost, protocol.NFTHelperStagePath, env, &stage); err != nil {
		return nil, err
	}
	if stage.BundleSHA256 != env.SHA256 || stage.StageID == "" || stage.RulesetSHA256 == "" {
		return nil, errors.New("nft helper stage response does not match pushed bundle")
	}
	return &stage, nil
}

// Commit applies a previously staged ruleset, verifying the helper
// acknowledged exactly the staged bundle and ruleset digests.
func (c *NFTClient) Commit(ctx context.Context, stage *protocol.NFTHelperStageResponse) (*protocol.NFTHelperStatus, error) {
	var st protocol.NFTHelperStatus
	if err := c.do(ctx, http.MethodPost, protocol.NFTHelperCommitPath,
		protocol.NFTHelperCommitRequest{StageID: stage.StageID, RulesetSHA256: stage.RulesetSHA256}, &st); err != nil {
		return nil, err
	}
	if st.BundleSHA256 != stage.BundleSHA256 || st.RulesetSHA256 != stage.RulesetSHA256 {
		return nil, errors.New("nft helper commit acknowledged a different bundle or ruleset")
	}
	c.mu.Lock()
	c.acked = stage.PolicyRevision
	c.mu.Unlock()
	return &st, nil
}

// DNSAllow relays DNS observations to the helper's POST /v1/dns-allow. The
// helper re-evaluates every answer independently.
func (c *NFTClient) DNSAllow(ctx context.Context, req protocol.NFTHelperDNSAllowRequest) (*protocol.NFTHelperDNSAllowResponse, error) {
	var resp protocol.NFTHelperDNSAllowResponse
	if err := c.do(ctx, http.MethodPost, protocol.NFTHelperDNSAllowPath, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Push stages env and commits exactly the ruleset digest the helper rendered.
func (c *NFTClient) Push(ctx context.Context, env protocol.AgentPolicyEnvelope) (*protocol.NFTHelperStatus, error) {
	stage, err := c.Stage(ctx, env)
	if err != nil {
		return nil, err
	}
	return c.Commit(ctx, stage)
}

// Reconcile pushes the current envelope when the helper's applied bundle
// differs, and records adapter status.
func (c *NFTClient) Reconcile(ctx context.Context, src EnvelopeSource) error {
	st, err := c.HelperStatus(ctx)
	if err != nil {
		c.record(nil, "error", err)
		return err
	}
	env, ok := src.CurrentEnvelope()
	if !ok {
		err = errors.New("no current verified policy to enforce")
		c.record(st, "degraded", err)
		return err
	}
	if st.BundleSHA256 != env.SHA256 || st.Mode == "bootstrap" {
		if st, err = c.Push(ctx, env); err != nil {
			c.record(nil, "error", err)
			return err
		}
	}
	c.recordApplied(st)
	if c.evictor != nil && st.BundleSHA256 == env.SHA256 && st.Mode == "active" {
		c.evictor.Apply(ctx, env)
	}
	return nil
}

// recordApplied maps a helper status to the nft_helper adapter status.
func (c *NFTClient) recordApplied(st *protocol.NFTHelperStatus) {
	switch {
	case st.Mode == "dry_run":
		c.record(st, "degraded", errors.New("nft helper in dry_run mode"))
	case st.LastError != "":
		c.record(st, "degraded", errors.New(st.LastError))
	default:
		c.record(st, "ok", nil)
	}
}

func (c *NFTClient) record(st *protocol.NFTHelperStatus, status string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.status = status
	c.lastError = ""
	if err != nil {
		c.lastError = err.Error()
	}
	if st != nil {
		c.installed = st.AppliedRevision
	}
}

// Adapter reports the nft_helper adapter status for agent health.
func (c *NFTClient) Adapter() protocol.Adapter {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return protocol.Adapter{Name: "nft_helper", Status: c.status, LastError: c.lastError}
}

// Revisions returns (installed, acked) policy revisions.
func (c *NFTClient) Revisions() (int64, int64) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.installed, c.acked
}

func (c *NFTClient) Run(ctx context.Context, src EnvelopeSource, interval time.Duration, logger *slog.Logger) {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		if err := c.Reconcile(ctx, src); err != nil && ctx.Err() == nil {
			logger.Warn("nft helper reconcile failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
