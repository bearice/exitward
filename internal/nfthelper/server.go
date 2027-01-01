package nfthelper

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/bearice/exitward/internal/protocol"
)

// StageTTL bounds the time between stage and commit. Kernel element timeouts
// for temporary grants are computed at stage time, so a stale stage must not
// be committed.
const StageTTL = 60 * time.Second

type staged struct {
	id      string
	env     protocol.AgentPolicyEnvelope
	bundle  *protocol.AgentPolicyBundle
	ruleset *Ruleset
	check   protocol.SignatureCheck
	created time.Time
}

type applied struct {
	revision     int64
	stateVersion int64
	rulesetSHA   string
	bundleSHA    string
	mode         string
	validUntil   time.Time
}

// Server holds helper state. All mutating operations, including nft
// execution, are serialized by mu.
type Server struct {
	mu     sync.Mutex
	cfg    *Config
	rc     RenderConfig
	trust  *protocol.PolicyTrust
	skew   time.Duration
	runner Runner
	now    func() time.Time
	logger *slog.Logger
	hwm    *highWater
	// dualFloor is the newest committed bundle whose ML-DSA-65 signature
	// verified against a pinned key (persisted at dualFloorPath). It is a
	// ratchet: a bundle lacking a valid ML-DSA-65 signature may replace it
	// only if strictly newer, so an agent cannot strip the signature from
	// the current bundle to turn the mark Ed25519-only before the switch.
	dualFloor *highWater
	// blocked refuses every stage and commit until an operator fixes the
	// stored marks and restarts the helper. blockedReason says why and how to
	// recover. It is set only at start from the helper's own files; nothing
	// on the socket can change or clear it (unlike lastRejection, which the
	// agent can overwrite with any request the helper refuses).
	blocked       bool
	blockedReason string
	// floorIgnored says why a dual-signed floor file was ignored at start
	// (its ML-DSA-65 key is no longer pinned). Informational, not blocking.
	floorIgnored string
	applied      applied
	lastError    string
	// check is the signature check of the applied signed bundle (nil in
	// bootstrap); lastRejection is the latest stage/commit rejection.
	check         *protocol.SignatureCheck
	lastRejection string
	stage         *staged
	dns           dnsAllowState
}

// NewServer builds a helper server from a validated config.
func NewServer(cfg *Config, runner Runner, logger *slog.Logger) (*Server, error) {
	rc, err := cfg.RenderConfig()
	if err != nil {
		return nil, err
	}
	trust, err := cfg.ParseTrust()
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{cfg: cfg, rc: rc, trust: trust, skew: time.Duration(cfg.MaxClockSkewSec) * time.Second,
		runner: runner, now: func() time.Time { return time.Now().UTC() }, logger: logger, dns: newDNSAllowState()}, nil
}

// SetClock overrides the time source (tests).
func (s *Server) SetClock(now func() time.Time) { s.mu.Lock(); defer s.mu.Unlock(); s.now = now }

// Status returns the helper's applied state.
func (s *Server) Status() protocol.NFTHelperStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.statusLocked()
}

func (s *Server) statusLocked() protocol.NFTHelperStatus {
	mode := s.applied.mode
	if s.cfg.DryRun {
		mode = ModeDryRun
	}
	st := protocol.NFTHelperStatus{AppliedRevision: s.applied.revision, AppliedStateVersion: s.applied.stateVersion,
		RulesetSHA256: s.applied.rulesetSHA, BundleSHA256: s.applied.bundleSHA, Mode: mode, LastError: s.lastError,
		DNSAllowActive: len(s.dns.live), SignatureMode: string(s.trust.Mode()),
		TrustedMLDSA65KeyIDs: s.trust.MLDSA65KeyIDs(), LastRejection: s.lastRejection}
	if s.blocked {
		// last_error carries the reason too, so agents that predate
		// blocked/blocked_reason still report the helper as degraded.
		st.Blocked = true
		st.BlockedReason = s.blockedReason
		if s.lastError == "" || s.lastError == s.blockedReason {
			st.LastError = s.blockedReason
		} else {
			st.LastError = s.blockedReason + "; " + s.lastError
		}
	}
	if s.dualFloor != nil {
		st.MLDSA65FloorRevision = s.dualFloor.PolicyRevision
	} else {
		st.MLDSA65FloorIgnored = s.floorIgnored
	}
	if s.check != nil {
		ok := s.check.MLDSA65Verified()
		st.MLDSA65Verified = &ok
		st.MLDSA65KeyID = s.check.MLDSA65KeyID
		st.MLDSA65Error = s.check.MLDSA65Error
	}
	return st
}

// verifyStored checks a persisted envelope's signature and canonical form at
// its own issue time; freshness is decided separately by the caller. err is
// set when the envelope does not verify even under the Ed25519-only floor
// trust (a corrupt or foreign mark). enforceable reports whether it passes the
// full configured trust; in ed25519+mldsa65 mode a floor-only (Ed25519-only)
// envelope is a legacy mark written before the switch.
func (s *Server) verifyStored(env protocol.AgentPolicyEnvelope) (b *protocol.AgentPolicyBundle, chk protocol.SignatureCheck, enforceable bool, err error) {
	var issued struct {
		IssuedAt string `json:"issued_at"`
	}
	if err := json.Unmarshal(env.PayloadJSON, &issued); err != nil {
		return nil, chk, false, err
	}
	at, err := time.Parse(time.RFC3339Nano, issued.IssuedAt)
	if err != nil {
		return nil, chk, false, err
	}
	b, err = s.trust.FloorOnly().VerifyAgentPolicyEnvelope(env, at, s.skew)
	if err != nil {
		return nil, chk, false, err
	}
	if b.NetworkID != s.cfg.NetworkID {
		return nil, chk, false, errors.New("stored policy network_id does not match helper network_id")
	}
	_, chk, fullErr := s.trust.VerifyAgentPolicyEnvelopeDetail(env, at, s.skew)
	return b, chk, fullErr == nil, nil
}

// Start performs the cold-start sequence: restore a still-valid signed bundle
// from the HWM sidecar, otherwise load the strict bootstrap guard. It must run
// before the socket is opened.
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.loadDualFloorLocked()
	var cached *protocol.AgentPolicyBundle
	var cachedEnv protocol.AgentPolicyEnvelope
	var cachedChk protocol.SignatureCheck
	raw, err := os.ReadFile(s.cfg.HWMPath)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		s.blockLocked(s.cfg.HWMPath, "high-water mark", "cannot be read ("+err.Error()+")")
	default:
		if jerr := json.Unmarshal(raw, &cachedEnv); jerr != nil {
			s.blockLocked(s.cfg.HWMPath, "high-water mark", "is corrupt ("+jerr.Error()+")")
			break
		}
		b, chk, enforceable, verr := s.verifyStored(cachedEnv)
		if verr != nil {
			s.blockLocked(s.cfg.HWMPath, "high-water mark", "does not verify ("+verr.Error()+")")
			break
		}
		h := highWaterOf(b, cachedEnv.SHA256)
		if !s.blocked && chk.MLDSA65Verified() && (s.dualFloor == nil || checkHighWater(s.dualFloor, h) == nil) {
			// Seeds the ratchet on upgrade and repairs a lost floor file.
			// Never over a floor file that failed to load: that would
			// silently drop the floor the operator has to look at.
			s.saveDualFloorLocked(cachedEnv, h)
		}
		if !enforceable {
			// A mark that only an Ed25519 signature vouches for, under a
			// mode that requires ML-DSA-65 as well. It is not trusted as the
			// rollback floor: a mark forged with a compromised Ed25519 key
			// before the switch would otherwise lock out real policy for
			// good. The dual-signed floor, if any, still applies.
			s.hwm = s.dualFloor
			floor := "none"
			if s.dualFloor != nil {
				floor = "revision " + fmt.Sprint(s.dualFloor.PolicyRevision)
			}
			s.logger.Warn("ignoring Ed25519-only helper high-water mark under dual signature mode", "revision", b.PolicyRevision, "mldsa65_error", chk.MLDSA65Error, "dual_signed_floor", floor)
			s.lastError = "helper high-water mark (revision " + fmt.Sprint(b.PolicyRevision) + ") is not signed with ML-DSA-65 by a pinned key (" + chk.MLDSA65Error + ") and signature_mode is " + string(s.trust.Mode()) + "; ignored it (dual-signed rollback floor: " + floor + "), strict bootstrap loaded until the agent stages a dual-signed bundle"
			break
		}
		s.hwm = &h
		issued, _ := time.Parse(time.RFC3339Nano, b.IssuedAt)
		until, _ := time.Parse(time.RFC3339Nano, b.ValidUntil)
		switch {
		case issued.After(now.Add(s.skew)):
			s.lastError = "cached policy issued in the future (clock rollback?); strict bootstrap loaded"
		case !until.After(now):
			s.lastError = "cached policy expired; strict bootstrap loaded"
		default:
			cached = b
			cachedChk = chk
		}
	}
	if cached != nil {
		rs, rerr := Render(s.rc, cached, now)
		if rerr == nil {
			rerr = s.applyActiveLocked(ctx, rs, cached, now)
		}
		if rerr == nil {
			until, _ := time.Parse(time.RFC3339Nano, cached.ValidUntil)
			s.applied = applied{revision: cached.PolicyRevision, stateVersion: cached.StateVersion, rulesetSHA: rs.SHA256, bundleSHA: cachedEnv.SHA256, mode: ModeActive, validUntil: until}
			s.check = &cachedChk
			s.lastError = ""
			s.logger.Info("restored cached signed policy", "revision", cached.PolicyRevision, "ruleset_sha256", rs.SHA256)
			return nil
		}
		s.lastError = "restore cached policy failed: " + rerr.Error()
	}
	return s.loadBootstrapLocked(ctx)
}

func (s *Server) loadBootstrapLocked(ctx context.Context) error {
	s.deactivateDNSLocked()
	s.check = nil
	rs := RenderBootstrap(s.rc)
	if err := s.applyLocked(ctx, rs); err != nil {
		s.lastError = "apply strict bootstrap failed: " + err.Error()
		s.applied = applied{mode: ModeBootstrap}
		return err
	}
	s.applied = applied{rulesetSHA: rs.SHA256, mode: ModeBootstrap}
	s.logger.Warn("strict bootstrap ruleset loaded", "ruleset_sha256", rs.SHA256, "strict_cidrs", len(s.rc.StrictBootstrapCIDRs))
	return nil
}

func (s *Server) applyLocked(ctx context.Context, rs *Ruleset) error {
	if s.cfg.DryRun {
		return nil
	}
	return s.runner.Apply(ctx, rs.Script)
}

// CheckExpiry falls back to the strict bootstrap guard once the applied
// bundle's validity window has closed.
func (s *Server) CheckExpiry(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.applied.mode != ModeActive || s.applied.validUntil.After(s.now()) {
		return
	}
	s.logger.Warn("applied policy expired; loading strict bootstrap", "revision", s.applied.revision)
	if err := s.loadBootstrapLocked(ctx); err == nil {
		s.lastError = "applied policy expired; strict bootstrap loaded"
	}
}

type httpError struct {
	code int
	err  error
}

func (e *httpError) Error() string { return e.err.Error() }
func (e *httpError) Unwrap() error { return e.err }

func reject(code int, err error) error { return &httpError{code: code, err: err} }

// Stage verifies an envelope independently, renders it, and (unless dry_run)
// validates the script with `nft -c`. Nothing is applied.
func (s *Server) Stage(ctx context.Context, env protocol.AgentPolicyEnvelope) (_ *protocol.NFTHelperStageResponse, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() { s.noteRejection("stage", err) }()
	now := s.now()
	if s.blocked {
		return nil, reject(http.StatusConflict, s.blockedErrLocked())
	}
	b, chk, err := s.trust.VerifyAgentPolicyEnvelopeDetail(env, now, s.skew)
	if err != nil {
		return nil, reject(http.StatusUnprocessableEntity, err)
	}
	if b.NetworkID != s.cfg.NetworkID {
		return nil, reject(http.StatusConflict, errors.New("agent policy network_id does not match helper network_id"))
	}
	if err := s.checkFloorsLocked(highWaterOf(b, env.SHA256), chk); err != nil {
		return nil, reject(http.StatusConflict, err)
	}
	rs, err := Render(s.rc, b, now)
	if err != nil {
		return nil, reject(http.StatusUnprocessableEntity, fmt.Errorf("render: %w", err))
	}
	if !s.cfg.DryRun {
		if err := s.runner.Check(ctx, rs.Script); err != nil {
			s.lastError = err.Error()
			return nil, reject(http.StatusUnprocessableEntity, err)
		}
	}
	var idb [16]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return nil, err
	}
	s.stage = &staged{id: hex.EncodeToString(idb[:]), env: env, bundle: b, ruleset: rs, check: chk, created: now}
	return &protocol.NFTHelperStageResponse{StageID: s.stage.id, RulesetSHA256: rs.SHA256, BundleSHA256: env.SHA256,
		PolicyRevision: b.PolicyRevision, StateVersion: b.StateVersion}, nil
}

// Commit applies exactly the staged ruleset identified by (stage_id,
// ruleset_sha256) and advances the durable high-water mark.
func (s *Server) Commit(ctx context.Context, req protocol.NFTHelperCommitRequest) (_ *protocol.NFTHelperStatus, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() { s.noteRejection("commit", err) }()
	now := s.now()
	st := s.stage
	if st == nil || req.StageID == "" || req.StageID != st.id {
		return nil, reject(http.StatusConflict, errors.New("unknown stage_id"))
	}
	if req.RulesetSHA256 != st.ruleset.SHA256 {
		return nil, reject(http.StatusConflict, errors.New("ruleset_sha256 mismatch"))
	}
	if now.Sub(st.created) > StageTTL || now.Before(st.created) {
		s.stage = nil
		return nil, reject(http.StatusConflict, errors.New("stage expired"))
	}
	if s.blocked {
		return nil, reject(http.StatusConflict, s.blockedErrLocked())
	}
	// Re-verify: the bundle may have expired between stage and commit.
	if _, err := s.trust.VerifyAgentPolicyEnvelope(st.env, now, s.skew); err != nil {
		s.stage = nil
		return nil, reject(http.StatusUnprocessableEntity, err)
	}
	next := highWaterOf(st.bundle, st.env.SHA256)
	if err := s.checkFloorsLocked(next, st.check); err != nil {
		s.stage = nil
		return nil, reject(http.StatusConflict, err)
	}
	// The durable high-water mark advances before the kernel load, as in the
	// agent: a failed apply can be retried with the same bundle, but a crash
	// can never re-open a rollback window.
	if st.check.MLDSA65Verified() {
		// The ratchet is written first: a crash between the two writes
		// leaves the floor at least as new as the mark.
		if err := saveAtomicJSON(s.dualFloorPath(), st.env); err != nil {
			s.lastError = "persist dual-signed high-water mark: " + err.Error()
			return nil, err
		}
		df := next
		s.dualFloor = &df
	}
	if err := saveAtomicJSON(s.cfg.HWMPath, st.env); err != nil {
		s.lastError = "persist high-water mark: " + err.Error()
		return nil, err
	}
	s.hwm = &next
	if err := s.applyActiveLocked(ctx, st.ruleset, st.bundle, now); err != nil {
		s.lastError = err.Error()
		return nil, err
	}
	until, _ := time.Parse(time.RFC3339Nano, st.bundle.ValidUntil)
	s.applied = applied{revision: st.bundle.PolicyRevision, stateVersion: st.bundle.StateVersion, rulesetSHA: st.ruleset.SHA256,
		bundleSHA: st.env.SHA256, mode: ModeActive, validUntil: until}
	chk := st.check
	s.check = &chk
	s.lastError = ""
	s.stage = nil
	s.logger.Info("policy committed", "revision", st.bundle.PolicyRevision, "state_version", st.bundle.StateVersion,
		"ruleset_sha256", st.ruleset.SHA256, "dry_run", s.cfg.DryRun)
	st2 := s.statusLocked()
	return &st2, nil
}

// errStripsDualFloor rejects an envelope that would replace the dual-signed
// mark with a copy of the same bundle lacking a valid ML-DSA-65 signature.
var errStripsDualFloor = errors.New("agent policy would replace a dual-signed high-water mark with a copy lacking a valid ML-DSA-65 signature")

// checkFloorsLocked applies the rollback checks against the normal mark and
// the dual-signed floor. A bundle without a valid ML-DSA-65 signature must be
// strictly newer than the dual-signed floor; a newer Ed25519-only bundle
// (e.g. from a rolled-back server) is still accepted in ed25519 mode, and the
// floor stays where it was.
func (s *Server) checkFloorsLocked(next highWater, chk protocol.SignatureCheck) error {
	if err := checkHighWater(s.hwm, next); err != nil {
		return err
	}
	if s.dualFloor == nil {
		return nil
	}
	if err := checkHighWater(s.dualFloor, next); err != nil {
		return err
	}
	if !chk.MLDSA65Verified() && next.BundleSHA256 == s.dualFloor.BundleSHA256 {
		return errStripsDualFloor
	}
	return nil
}

func (s *Server) dualFloorPath() string { return s.cfg.HWMPath + ".mldsa65" }

// loadDualFloorLocked restores the dual-signed floor. A file that cannot be
// read or fails even the Ed25519 check (corrupt, foreign, or signed by an
// Ed25519 key that is no longer pinned) blocks, like the normal mark. One
// whose ML-DSA-65 signature no longer verifies (its key was unpinned) is
// ignored with a warning.
func (s *Server) loadDualFloorLocked() {
	raw, err := os.ReadFile(s.dualFloorPath())
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var env protocol.AgentPolicyEnvelope
	if err == nil {
		err = json.Unmarshal(raw, &env)
	}
	var b *protocol.AgentPolicyBundle
	var chk protocol.SignatureCheck
	if err == nil {
		b, chk, _, err = s.verifyStored(env)
	}
	if err != nil {
		s.blockLocked(s.dualFloorPath(), "dual-signed high-water mark", "cannot be loaded ("+err.Error()+")")
		return
	}
	if !chk.MLDSA65Verified() {
		s.logger.Warn("ignoring dual-signed high-water mark whose ML-DSA-65 signature no longer verifies", "revision", b.PolicyRevision, "mldsa65_error", chk.MLDSA65Error)
		s.floorIgnored = "dual-signed floor " + s.dualFloorPath() + " (revision " + fmt.Sprint(b.PolicyRevision) + ") ignored: " +
			chk.MLDSA65Error + "; the next bundle with a valid ML-DSA-65 signature re-seeds it"
		return
	}
	h := highWaterOf(b, env.SHA256)
	s.dualFloor = &h
}

// errBlockedPrefix starts every refusal while the helper is blocked.
const errBlockedPrefix = "helper refuses policy updates: "

// blockLocked marks the helper blocked because the stored mark at path
// failed to load. The file is left untouched for the operator.
func (s *Server) blockLocked(path, what, problem string) {
	reason := "helper " + what + " " + path + " " + problem + "; every policy update is refused until it is fixed (manual reset required). " +
		recoveryHint(problem) + " (docs/POLICY_SIGNING.md, \"Recovering from a blocked high-water mark\")"
	s.logger.Error("helper high-water mark unusable; refusing policy updates", "path", path, "problem", problem)
	if s.blockedReason != "" {
		reason = s.blockedReason + " | " + reason
	}
	s.blocked = true
	s.blockedReason = reason
}

// recoveryHint tells the operator how to unblock. A mark signed by a key that
// is no longer pinned is best fixed by pinning that key again until a bundle
// signed with the current key is committed; anything else needs the file
// moved aside, which gives up the rollback floor it held.
func recoveryHint(problem string) string {
	if strings.Contains(problem, "is not pinned") {
		return "To recover, pin the key named above again (as an additional key, next to the current one) and restart the helper. " +
			"Remove the old key only once this helper's status shows mldsa65_floor_revision == applied_revision " +
			"(a bundle signed with the current key and carrying a valid ML-DSA-65 signature was applied); a newer Ed25519-only bundle " +
			"does not move the floor, so if the server cannot sign with ML-DSA-65 yet, keep the old key pinned until it can. " +
			"Alternatively stop the helper and move the file aside, which gives up the rollback floor it held."
	}
	return "To recover, stop the helper, move the file aside (keep it for inspection) and start the helper again. " +
		"For hwm_path.mldsa65 the helper re-seeds the floor from hwm_path if that is dual-signed, otherwise from the next bundle " +
		"with a valid ML-DSA-65 signature; until then the rollback floor it held is given up (do this in ed25519 mode, or make sure " +
		"the agent relays the current server revision). For hwm_path the helper starts in strict bootstrap until the agent stages a bundle."
}

func (s *Server) blockedErrLocked() error { return errors.New(errBlockedPrefix + s.blockedReason) }

func (s *Server) saveDualFloorLocked(env protocol.AgentPolicyEnvelope, h highWater) {
	if s.dualFloor != nil && *s.dualFloor == h {
		return
	}
	if err := saveAtomicJSON(s.dualFloorPath(), env); err != nil {
		s.logger.Warn("persist dual-signed high-water mark failed", "err", err)
	}
	s.dualFloor = &h
}

// noteRejection records a stage/commit rejection for status. Only verdicts
// on the request (4xx) count; internal failures already set lastError.
func (s *Server) noteRejection(op string, err error) {
	var he *httpError
	if err != nil && errors.As(err, &he) {
		s.lastRejection = s.now().Format(time.RFC3339) + " " + op + ": " + err.Error()
		s.logger.Warn("policy "+op+" rejected", "err", err)
	}
}

// Handler serves the helper HTTP-over-unix API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+protocol.NFTHelperStatusPath, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.Status())
	})
	mux.HandleFunc("POST "+protocol.NFTHelperStagePath, func(w http.ResponseWriter, r *http.Request) {
		var env protocol.AgentPolicyEnvelope
		if err := decodeBody(w, r, &env); err != nil {
			writeErr(w, err)
			return
		}
		resp, err := s.Stage(r.Context(), env)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})
	mux.HandleFunc("POST "+protocol.NFTHelperCommitPath, func(w http.ResponseWriter, r *http.Request) {
		var req protocol.NFTHelperCommitRequest
		if err := decodeBody(w, r, &req); err != nil {
			writeErr(w, err)
			return
		}
		resp, err := s.Commit(r.Context(), req)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})
	mux.HandleFunc("POST "+protocol.NFTHelperDNSAllowPath, func(w http.ResponseWriter, r *http.Request) {
		var req protocol.NFTHelperDNSAllowRequest
		if err := decodeBody(w, r, &req); err != nil {
			writeErr(w, err)
			return
		}
		resp, err := s.DNSAllow(r.Context(), req)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})
	return mux
}

func decodeBody(w http.ResponseWriter, r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, protocol.NFTHelperMaxBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return reject(http.StatusRequestEntityTooLarge, errors.New("request body too large"))
		}
		return reject(http.StatusBadRequest, fmt.Errorf("decode request: %w", err))
	}
	if _, err := dec.Token(); err != io.EOF {
		return reject(http.StatusBadRequest, errors.New("trailing data after JSON body"))
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, err error) {
	code := http.StatusInternalServerError
	var he *httpError
	if errors.As(err, &he) {
		code = he.code
	}
	writeJSON(w, code, protocol.NFTHelperError{Error: err.Error()})
}

// ListenUnix opens the helper socket with the configured mode, refusing to
// remove anything at socket_path that is not a stale socket.
func ListenUnix(path string, mode os.FileMode) (net.Listener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("socket_path %q exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, mode); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}
