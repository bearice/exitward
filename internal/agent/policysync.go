package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/protocol"
)

const maxPolicyBody = 16 << 20

type policyHighWater struct {
	AgentID              string `json:"agent_id"`
	NetworkID            string `json:"network_id"`
	PolicyRevision       int64  `json:"policy_revision"`
	PolicyRevisionSHA256 string `json:"policy_revision_sha256"`
	StateVersion         int64  `json:"state_version"`
	IssuedAt             string `json:"issued_at"`
	BundleSHA256         string `json:"bundle_sha256"`
}
type policyCacheFile struct {
	Envelope  protocol.AgentPolicyEnvelope `json:"envelope"`
	HighWater policyHighWater              `json:"high_water"`
}

type PolicySyncer struct {
	mu             sync.RWMutex
	client         *http.Client
	endpoint       string
	token          string
	pub            ed25519.PublicKey
	cfg            config.PolicySyncConfig
	now            func() time.Time
	current        *protocol.AgentPolicyBundle
	hwm            policyHighWater
	etag           string
	status         string
	lastError      string
	requireFresher bool
}

func NewPolicySyncer(client *http.Client, serverURL, token string, cfg config.PolicySyncConfig) (*PolicySyncer, error) {
	pub, err := cfg.ParsePublicKey()
	if err != nil {
		return nil, err
	}
	return &PolicySyncer{client: client, endpoint: strings.TrimRight(serverURL, "/") + "/api/v1/agent/policy", token: token, pub: pub, cfg: cfg, now: func() time.Time { return time.Now().UTC() }, status: "degraded"}, nil
}
func (s *PolicySyncer) SetClock(now func() time.Time) { s.mu.Lock(); defer s.mu.Unlock(); s.now = now }
func (s *PolicySyncer) Status() protocol.Adapter {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return protocol.Adapter{Name: "policy_sync", Status: s.status, LastError: s.lastError}
}
func (s *PolicySyncer) Snapshot() (*protocol.AgentPolicyBundle, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.current == nil {
		return nil, ""
	}
	copy := *s.current
	return &copy, s.hwm.BundleSHA256
}
func (s *PolicySyncer) setError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = "error"
	s.lastError = err.Error()
}
func (s *PolicySyncer) LoadCache() error {
	raw, err := os.ReadFile(s.cfg.CachePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		s.setError(err)
		return err
	}
	var saved policyCacheFile
	if err := json.Unmarshal(raw, &saved); err != nil {
		s.setError(fmt.Errorf("invalid policy cache: %w", err))
		s.mu.Lock()
		s.requireFresher = true
		s.mu.Unlock()
		return err
	}
	s.mu.Lock()
	s.hwm = saved.HighWater
	s.mu.Unlock()
	now := s.now()
	bundle, err := protocol.VerifyAgentPolicyEnvelope(s.pub, saved.Envelope, now, time.Duration(s.cfg.MaxClockSkewSec)*time.Second)
	if err != nil {
		// Recheck at the signed issue time to distinguish expiry from a bad
		// signature without ever applying stale policy.
		var issued struct {
			IssuedAt string `json:"issued_at"`
		}
		_ = json.Unmarshal(saved.Envelope.PayloadJSON, &issued)
		at, parseErr := time.Parse(time.RFC3339Nano, issued.IssuedAt)
		if parseErr == nil {
			if signed, sigErr := protocol.VerifyAgentPolicyEnvelope(s.pub, saved.Envelope, at, time.Duration(s.cfg.MaxClockSkewSec)*time.Second); sigErr == nil && signed.AgentID == saved.HighWater.AgentID && signed.NetworkID == saved.HighWater.NetworkID && signed.PolicyRevision == saved.HighWater.PolicyRevision && signed.PolicyRevisionSHA256 == saved.HighWater.PolicyRevisionSHA256 && signed.StateVersion == saved.HighWater.StateVersion && signed.IssuedAt == saved.HighWater.IssuedAt && saved.Envelope.SHA256 == saved.HighWater.BundleSHA256 && strings.Contains(err.Error(), "validity window") {
				s.mu.Lock()
				s.status = "degraded"
				s.lastError = "cached policy expired"
				s.mu.Unlock()
				return err
			}
		}
		s.setError(fmt.Errorf("invalid policy cache: %w", err))
		s.mu.Lock()
		s.requireFresher = true
		s.mu.Unlock()
		return err
	}
	if bundle.AgentID != saved.HighWater.AgentID || bundle.NetworkID != saved.HighWater.NetworkID || bundle.PolicyRevision != saved.HighWater.PolicyRevision || bundle.PolicyRevisionSHA256 != saved.HighWater.PolicyRevisionSHA256 || bundle.StateVersion != saved.HighWater.StateVersion || bundle.IssuedAt != saved.HighWater.IssuedAt || saved.Envelope.SHA256 != saved.HighWater.BundleSHA256 {
		err = errors.New("policy cache high-water mismatch")
		s.setError(err)
		s.mu.Lock()
		s.requireFresher = true
		s.mu.Unlock()
		return err
	}
	s.mu.Lock()
	s.current = bundle
	s.etag = "\"" + saved.Envelope.SHA256 + "\""
	s.status = "ok"
	s.lastError = ""
	s.mu.Unlock()
	return nil
}
func (s *PolicySyncer) SyncOnce(ctx context.Context) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.endpoint, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Accept", "application/json")
	s.mu.RLock()
	etag := s.etag
	s.mu.RUnlock()
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		s.setError(err)
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		s.mu.Lock()
		if s.current == nil {
			err = errors.New("304 without a cached policy")
		} else if until, parseErr := time.Parse(time.RFC3339Nano, s.current.ValidUntil); parseErr != nil || !until.After(s.now()) {
			err = errors.New("cached policy expired after 304")
		}
		if err != nil {
			s.status = "degraded"
			s.lastError = err.Error()
		} else {
			s.status = "ok"
			s.lastError = ""
		}
		s.mu.Unlock()
		return false, err
	}
	if resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("agent policy pull: HTTP %d", resp.StatusCode)
		s.setError(err)
		return false, err
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxPolicyBody+1))
	if err != nil {
		s.setError(err)
		return false, err
	}
	if len(raw) > maxPolicyBody {
		err = errors.New("agent policy response too large")
		s.setError(err)
		return false, err
	}
	var env protocol.AgentPolicyEnvelope
	if err = json.Unmarshal(raw, &env); err != nil {
		s.setError(err)
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	b, err := protocol.VerifyAgentPolicyEnvelope(s.pub, env, now, time.Duration(s.cfg.MaxClockSkewSec)*time.Second)
	if err != nil {
		s.status = "error"
		s.lastError = err.Error()
		return false, err
	}
	if resp.Header.Get("ETag") != "\""+env.SHA256+"\"" {
		err = errors.New("agent policy ETag mismatch")
	}
	h := s.hwm
	if err == nil && h.AgentID != "" && (b.AgentID != h.AgentID || b.NetworkID != h.NetworkID) {
		err = errors.New("agent policy identity mismatch")
	}
	issued, parseErr := time.Parse(time.RFC3339Nano, b.IssuedAt)
	if err == nil && parseErr != nil {
		err = parseErr
	}
	oldIssued, _ := time.Parse(time.RFC3339Nano, h.IssuedAt)
	if err == nil && (b.PolicyRevision < h.PolicyRevision || b.StateVersion < h.StateVersion || (!oldIssued.IsZero() && issued.Before(oldIssued))) {
		err = errors.New("agent policy rollback rejected")
	}
	if err == nil && b.PolicyRevision > 0 && b.PolicyRevision == h.PolicyRevision && h.PolicyRevisionSHA256 != "" && b.PolicyRevisionSHA256 != h.PolicyRevisionSHA256 {
		err = errors.New("policy revision equivocation rejected")
	}
	if err == nil && b.PolicyRevision == h.PolicyRevision && b.StateVersion == h.StateVersion && b.IssuedAt == h.IssuedAt && h.BundleSHA256 != "" && env.SHA256 != h.BundleSHA256 {
		err = errors.New("agent policy bundle equivocation rejected")
	}
	if err == nil && s.requireFresher && !oldIssued.IsZero() && !issued.After(oldIssued) {
		err = errors.New("fresh agent policy required after invalid cache")
	}
	if err != nil {
		s.status = "error"
		s.lastError = err.Error()
		return false, err
	}
	next := policyHighWater{AgentID: b.AgentID, NetworkID: b.NetworkID, PolicyRevision: b.PolicyRevision, PolicyRevisionSHA256: b.PolicyRevisionSHA256, StateVersion: b.StateVersion, IssuedAt: b.IssuedAt, BundleSHA256: env.SHA256}
	if err = savePolicyCache(s.cfg.CachePath, policyCacheFile{Envelope: env, HighWater: next}); err != nil {
		s.status = "error"
		s.lastError = err.Error()
		return false, err
	}
	changed := s.current == nil || s.hwm.BundleSHA256 != env.SHA256
	s.current = b
	s.hwm = next
	s.etag = "\"" + env.SHA256 + "\""
	s.status = "ok"
	s.lastError = ""
	s.requireFresher = false
	return changed, nil
}
func savePolicyCache(path string, v policyCacheFile) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".policy-cache-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err = f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func (s *PolicySyncer) Run(ctx context.Context, logger *slog.Logger) {
	tick := time.NewTicker(time.Duration(s.cfg.SyncIntervalSec) * time.Second)
	defer tick.Stop()
	for {
		changed, err := s.SyncOnce(ctx)
		if err != nil && ctx.Err() == nil {
			logger.Warn("agent policy sync failed", "err", err)
		} else if changed {
			logger.Info("agent policy updated")
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
