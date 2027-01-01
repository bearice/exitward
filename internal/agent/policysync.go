package agent

import (
	"context"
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
	mu         sync.RWMutex
	client     *http.Client
	endpoint   string
	token      string
	trust      *protocol.PolicyTrust
	lastCheck  protocol.SignatureCheck
	cfg        config.PolicySyncConfig
	now        func() time.Time
	current    *protocol.AgentPolicyBundle
	currentEnv protocol.AgentPolicyEnvelope
	hwm        policyHighWater
	// dualFloor is the newest accepted bundle whose ML-DSA-65 signature
	// verified (persisted at dualFloorPath). A bundle lacking a valid
	// ML-DSA-65 signature may replace it only if strictly newer, so a
	// stripped copy of the current bundle (e.g. from a network attacker on
	// the plain-HTTP link) cannot turn the mark Ed25519-only before the
	// switch to ed25519+mldsa65.
	dualFloor      *policyHighWater
	etag           string
	status         string
	lastError      string
	requireFresher bool
	// blocked refuses every bundle until an operator fixes the stored marks
	// and restarts the agent; blockedReason names the file, the problem and
	// the recovery. It is set only by LoadCache and no later error hides it.
	blocked       bool
	blockedReason string
}

func NewPolicySyncer(client *http.Client, serverURL, token string, cfg config.PolicySyncConfig) (*PolicySyncer, error) {
	trust, err := cfg.ParseTrust()
	if err != nil {
		return nil, err
	}
	return &PolicySyncer{client: client, endpoint: strings.TrimRight(serverURL, "/") + "/api/v1/agent/policy", token: token, trust: trust, cfg: cfg, now: func() time.Time { return time.Now().UTC() }, status: "degraded"}, nil
}
func (s *PolicySyncer) SetClock(now func() time.Time) { s.mu.Lock(); defer s.mu.Unlock(); s.now = now }
func (s *PolicySyncer) Status() protocol.Adapter {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a := protocol.Adapter{Name: "policy_sync", Status: s.status, LastError: s.lastError, Counters: s.signatureCountersLocked()}
	if s.blocked {
		a.Status = "error"
		a.Reason = s.blockedReason
		if a.LastError == "" {
			a.LastError = s.blockedReason
		}
	}
	return a
}

// Trust returns the verifier trust set shared with the proxy, evictor and
// exporters.
func (s *PolicySyncer) Trust() *protocol.PolicyTrust { return s.trust }

// signatureCountersLocked exposes the signature posture in agent health:
// whether both signatures are required, whether the current bundle carried a
// valid ML-DSA-65 signature from a pinned key (useful before switching to
// dual mode), and how many keys are pinned per algorithm.
func (s *PolicySyncer) signatureCountersLocked() map[string]int64 {
	b := func(v bool) int64 {
		if v {
			return 1
		}
		return 0
	}
	return map[string]int64{
		"signature_requires_mldsa65": b(s.trust.RequiresMLDSA65()),
		"signature_mldsa65_verified": b(s.current != nil && s.lastCheck.MLDSA65Verified()),
		"trusted_ed25519_keys":       int64(len(s.trust.Ed25519KeyIDs())),
		"trusted_mldsa65_keys":       int64(len(s.trust.MLDSA65KeyIDs())),
	}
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

// CurrentEnvelope returns the exact signed envelope of the current, unexpired
// verified bundle so it can be relayed unmodified to exitward-nft-helper.
func (s *PolicySyncer) CurrentEnvelope() (protocol.AgentPolicyEnvelope, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.current == nil {
		return protocol.AgentPolicyEnvelope{}, false
	}
	if until, err := time.Parse(time.RFC3339Nano, s.current.ValidUntil); err != nil || !until.After(s.now()) {
		return protocol.AgentPolicyEnvelope{}, false
	}
	return s.currentEnv, true
}

// block marks the syncer blocked because a stored mark failed to load and
// returns the error to report. The file is left untouched.
func (s *PolicySyncer) block(reason string) error {
	err := errors.New(reason + "; every policy update is refused until it is fixed (manual reset required). " + agentRecoveryHint(reason) +
		" (docs/POLICY_SIGNING.md, \"Recovering from a blocked high-water mark\")")
	s.mu.Lock()
	s.requireFresher = true
	s.blocked = true
	s.blockedReason = err.Error()
	s.mu.Unlock()
	s.setError(err)
	return err
}

func agentRecoveryHint(reason string) string {
	if strings.Contains(reason, "is not pinned") {
		return "To recover, pin the key named above again (as an additional key, next to the current one) and restart the agent. " +
			"Remove the old key only once <cache_path>.hwm.mldsa65 holds a bundle signed with the current key and carrying a valid " +
			"ML-DSA-65 signature (the helper status then shows mldsa65_floor_revision == applied_revision); a newer Ed25519-only " +
			"bundle does not move the floor, so if the server cannot sign with ML-DSA-65 yet, keep the old key pinned until it can. " +
			"Alternatively stop the agent and move the file aside, which gives up the rollback floor it held."
	}
	if strings.HasPrefix(reason, "policy cache ") {
		return "To recover, stop the agent, move both files aside (keep them for inspection) and start the agent again; " +
			"it then accepts the next verified bundle from the server like a fresh install."
	}
	return "To recover, stop the agent, move the file aside (keep it for inspection) and start the agent again; it re-seeds " +
		"the floor from <cache_path>.hwm if that is dual-signed, otherwise from the next bundle with a valid ML-DSA-65 signature, " +
		"and until then the rollback floor it held is given up."
}

func (s *PolicySyncer) setError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = "error"
	s.lastError = err.Error()
}

// The sidecar contains a signed envelope, not a bare high-water mark. A
// corrupted cache can therefore be recovered without trusting attacker-edited
// revision numbers. Losing both signed copies fails closed.
func (s *PolicySyncer) highWaterPath() string { return s.cfg.CachePath + ".hwm" }

// storedPolicy is a persisted envelope that verified under the Ed25519-only
// floor trust. enforceable reports whether it also passes the configured
// trust; only then may it become the current policy or the rollback
// high-water mark. A floor-only copy under ed25519+mldsa65 mode is a legacy
// mark written before the switch: it is ignored rather than trusted, because
// a mark forged with a compromised Ed25519 key would otherwise lock out real
// policy for good (docs/POLICY_SIGNING.md describes the residual window).
type storedPolicy struct {
	bundle      *protocol.AgentPolicyBundle
	hwm         policyHighWater
	expired     bool
	enforceable bool
	check       protocol.SignatureCheck
}

func (s *PolicySyncer) verifyStored(env protocol.AgentPolicyEnvelope) (storedPolicy, error) {
	var issued struct {
		IssuedAt string `json:"issued_at"`
	}
	if err := json.Unmarshal(env.PayloadJSON, &issued); err != nil {
		return storedPolicy{}, err
	}
	at, err := time.Parse(time.RFC3339Nano, issued.IssuedAt)
	if err != nil {
		return storedPolicy{}, err
	}
	skew := time.Duration(s.cfg.MaxClockSkewSec) * time.Second
	b, err := s.trust.FloorOnly().VerifyAgentPolicyEnvelope(env, at, skew)
	if err != nil {
		return storedPolicy{}, err
	}
	if at.After(s.now().Add(skew)) {
		return storedPolicy{}, errors.New("cached policy issue time exceeds clock skew")
	}
	until, err := time.Parse(time.RFC3339Nano, b.ValidUntil)
	if err != nil {
		return storedPolicy{}, err
	}
	h := policyHighWater{AgentID: b.AgentID, NetworkID: b.NetworkID, PolicyRevision: b.PolicyRevision, PolicyRevisionSHA256: b.PolicyRevisionSHA256, StateVersion: b.StateVersion, IssuedAt: b.IssuedAt, BundleSHA256: env.SHA256}
	_, chk, fullErr := s.trust.VerifyAgentPolicyEnvelopeDetail(env, at, skew)
	return storedPolicy{bundle: b, hwm: h, expired: !until.After(s.now()), enforceable: fullErr == nil, check: chk}, nil
}

func sameHighWater(a, b policyHighWater) bool { return a == b }

func nextOf(b *protocol.AgentPolicyBundle, env protocol.AgentPolicyEnvelope) policyHighWater {
	return policyHighWater{AgentID: b.AgentID, NetworkID: b.NetworkID, PolicyRevision: b.PolicyRevision, PolicyRevisionSHA256: b.PolicyRevisionSHA256, StateVersion: b.StateVersion, IssuedAt: b.IssuedAt, BundleSHA256: env.SHA256}
}

func highWaterPrecedes(old, next policyHighWater) bool {
	if old.AgentID != next.AgentID || old.NetworkID != next.NetworkID ||
		old.PolicyRevision > next.PolicyRevision || old.StateVersion > next.StateVersion {
		return false
	}
	oldIssued, oldErr := time.Parse(time.RFC3339Nano, old.IssuedAt)
	nextIssued, nextErr := time.Parse(time.RFC3339Nano, next.IssuedAt)
	if oldErr != nil || nextErr != nil || nextIssued.Before(oldIssued) {
		return false
	}
	if old.PolicyRevision == next.PolicyRevision && old.PolicyRevisionSHA256 != next.PolicyRevisionSHA256 {
		return false
	}
	if old.PolicyRevision == next.PolicyRevision && old.StateVersion == next.StateVersion && old.IssuedAt == next.IssuedAt && old.BundleSHA256 != next.BundleSHA256 {
		return false
	}
	return !sameHighWater(old, next)
}

func (s *PolicySyncer) dualFloorPath() string { return s.highWaterPath() + ".mldsa65" }

// loadDualFloor restores the dual-signed floor. A file failing even the
// Ed25519 check is corrupt and fails closed; one whose ML-DSA-65 signature no
// longer verifies (its key was unpinned) is ignored.
func (s *PolicySyncer) loadDualFloor() error {
	raw, err := os.ReadFile(s.dualFloorPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var env protocol.AgentPolicyEnvelope
	if err == nil {
		err = json.Unmarshal(raw, &env)
	}
	var sp storedPolicy
	if err == nil {
		sp, err = s.verifyStored(env)
	}
	if err != nil {
		return s.block(fmt.Sprintf("dual-signed policy high-water mark %s cannot be loaded (%v)", s.dualFloorPath(), err))
	}
	if sp.check.MLDSA65Verified() {
		h := sp.hwm
		s.mu.Lock()
		s.dualFloor = &h
		s.mu.Unlock()
	}
	return nil
}

// seedDualFloor records env as the dual-signed floor if it is newer.
func (s *PolicySyncer) seedDualFloor(env protocol.AgentPolicyEnvelope, sp storedPolicy) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !sp.check.MLDSA65Verified() || (s.dualFloor != nil && !highWaterPrecedes(*s.dualFloor, sp.hwm)) {
		return
	}
	if err := savePolicyEnvelope(s.dualFloorPath(), env); err != nil {
		return
	}
	h := sp.hwm
	s.dualFloor = &h
}

func (s *PolicySyncer) LoadCache() error {
	if err := s.loadDualFloor(); err != nil {
		return err
	}
	sideRaw, sideErr := os.ReadFile(s.highWaterPath())
	cacheRaw, cacheErr := os.ReadFile(s.cfg.CachePath)
	if errors.Is(sideErr, os.ErrNotExist) && errors.Is(cacheErr, os.ErrNotExist) {
		s.mu.Lock()
		if s.dualFloor != nil {
			s.hwm = *s.dualFloor
		}
		s.mu.Unlock()
		return nil
	}
	var sideEnv protocol.AgentPolicyEnvelope
	var sideH policyHighWater
	sideValid, legacy := false, false
	sideProblem := "missing"
	if sideErr != nil && !errors.Is(sideErr, os.ErrNotExist) {
		sideProblem = sideErr.Error()
	}
	if sideErr == nil {
		if jerr := json.Unmarshal(sideRaw, &sideEnv); jerr != nil {
			sideProblem = "corrupt: " + jerr.Error()
		} else if sp, err := s.verifyStored(sideEnv); err != nil {
			sideProblem = err.Error()
		} else {
			s.seedDualFloor(sideEnv, sp)
			if sp.enforceable {
				sideH, sideValid = sp.hwm, true
			} else {
				legacy = true
			}
		}
	}
	var saved policyCacheFile
	var cached storedPolicy
	var cacheH policyHighWater
	cacheValid := false
	if cacheErr == nil && json.Unmarshal(cacheRaw, &saved) == nil {
		sp, err := s.verifyStored(saved.Envelope)
		if err == nil && sameHighWater(saved.HighWater, sp.hwm) {
			if sp.enforceable {
				cached, cacheH, cacheValid = sp, sp.hwm, true
			} else {
				legacy = true
			}
		}
	}
	if !sideValid && !cacheValid && legacy {
		// Only Ed25519-only copies under a mode that also requires
		// ML-DSA-65: fall back to the dual-signed floor, if any.
		s.mu.Lock()
		floor := "none"
		if s.dualFloor != nil {
			s.hwm = *s.dualFloor
			floor = fmt.Sprintf("revision %d", s.dualFloor.PolicyRevision)
		}
		err := errors.New("stored policy and high-water mark are not signed with ML-DSA-65 and signature_mode is " + string(s.trust.Mode()) + "; ignored them (dual-signed rollback floor: " + floor + "), fresh bundle required")
		s.status = "degraded"
		s.lastError = err.Error()
		s.mu.Unlock()
		return err
	}
	if !sideValid && !cacheValid {
		return s.block(fmt.Sprintf("policy cache %s and signed high-water mark %s are unavailable or invalid (%s)",
			s.cfg.CachePath, s.highWaterPath(), "high-water mark: "+sideProblem))
	}
	if !sideValid {
		// Upgrade legacy cache files, or repair a damaged sidecar, only from
		// a fully verified signed envelope and matching embedded HWM.
		if err := savePolicyEnvelope(s.highWaterPath(), saved.Envelope); err != nil {
			s.setError(err)
			return err
		}
		sideH, sideValid = cacheH, true
	}
	if cacheValid && highWaterPrecedes(sideH, cacheH) {
		// The cache itself is a newer signed copy. Repair a stale sidecar before
		// accepting it as the durable high-water mark.
		if err := savePolicyEnvelope(s.highWaterPath(), saved.Envelope); err != nil {
			s.setError(err)
			return err
		}
		sideH = cacheH
	}
	s.mu.Lock()
	s.hwm = sideH
	s.mu.Unlock()
	if !cacheValid || !sameHighWater(cacheH, sideH) {
		err := errors.New("policy cache invalid or older than signed high-water mark; fresh bundle required")
		s.mu.Lock()
		s.requireFresher = true
		s.mu.Unlock()
		s.setError(err)
		return err
	}
	if cached.expired {
		err := errors.New("cached policy expired")
		s.mu.Lock()
		s.status = "degraded"
		s.lastError = err.Error()
		s.mu.Unlock()
		return err
	}
	s.mu.Lock()
	s.current = cached.bundle
	s.currentEnv = saved.Envelope
	s.lastCheck = cached.check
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
	b, chk, err := s.trust.VerifyAgentPolicyEnvelopeDetail(env, now, time.Duration(s.cfg.MaxClockSkewSec)*time.Second)
	if err != nil {
		s.status = "error"
		s.lastError = err.Error()
		return false, err
	}
	if resp.Header.Get("ETag") != "\""+env.SHA256+"\"" {
		err = errors.New("agent policy ETag mismatch")
	}
	h := s.hwm
	if err == nil && s.blocked {
		err = errors.New("policy update refused: " + s.blockedReason)
	}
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
	// A damaged cache can be restored from the exact bundle already pinned by
	// the verified sidecar. Older or different same-timestamp bundles remain
	// subject to the rollback and equivocation checks above.
	if err == nil && s.requireFresher && !oldIssued.IsZero() && !issued.After(oldIssued) && env.SHA256 != h.BundleSHA256 {
		err = errors.New("fresh agent policy required after invalid cache")
	}
	if err == nil && s.dualFloor != nil {
		df := *s.dualFloor
		switch {
		case df.AgentID != b.AgentID || df.NetworkID != b.NetworkID:
			err = errors.New("agent policy identity mismatch")
		case !sameHighWater(df, nextOf(b, env)) && !highWaterPrecedes(df, nextOf(b, env)):
			err = errors.New("agent policy rollback rejected (below the dual-signed high-water mark)")
		case !chk.MLDSA65Verified() && env.SHA256 == df.BundleSHA256:
			err = errors.New("agent policy would replace a dual-signed high-water mark with a copy lacking a valid ML-DSA-65 signature")
		}
	}
	if err != nil {
		s.status = "error"
		s.lastError = err.Error()
		return false, err
	}
	next := policyHighWater{AgentID: b.AgentID, NetworkID: b.NetworkID, PolicyRevision: b.PolicyRevision, PolicyRevisionSHA256: b.PolicyRevisionSHA256, StateVersion: b.StateVersion, IssuedAt: b.IssuedAt, BundleSHA256: env.SHA256}
	if chk.MLDSA65Verified() {
		// The ratchet is written first, so it is never older than the mark.
		if err = savePolicyEnvelope(s.dualFloorPath(), env); err != nil {
			s.status = "error"
			s.lastError = err.Error()
			return false, err
		}
		df := next
		s.dualFloor = &df
	}
	if err = savePolicyEnvelope(s.highWaterPath(), env); err != nil {
		s.status = "error"
		s.lastError = err.Error()
		return false, err
	}
	s.hwm = next // The durable high-water mark advances even if cache writing fails.
	if err = savePolicyCache(s.cfg.CachePath, policyCacheFile{Envelope: env, HighWater: next}); err != nil {
		s.status = "error"
		s.lastError = err.Error()
		return false, err
	}
	changed := s.current == nil || s.etag != "\""+env.SHA256+"\""
	s.current = b
	s.currentEnv = env
	s.lastCheck = chk
	s.hwm = next
	s.etag = "\"" + env.SHA256 + "\""
	s.status = "ok"
	s.lastError = ""
	s.requireFresher = false
	return changed, nil
}
func savePolicyEnvelope(path string, v protocol.AgentPolicyEnvelope) error {
	return saveAtomicPolicyJSON(path, v)
}
func savePolicyCache(path string, v policyCacheFile) error { return saveAtomicPolicyJSON(path, v) }
func saveAtomicPolicyJSON(path string, v any) error {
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
