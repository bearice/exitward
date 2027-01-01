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
	mu        sync.Mutex
	cfg       *Config
	rc        RenderConfig
	trust     *protocol.PolicyTrust
	skew      time.Duration
	runner    Runner
	now       func() time.Time
	logger    *slog.Logger
	hwm       *highWater
	blocked   bool
	applied   applied
	lastError string
	stage     *staged
	dns       dnsAllowState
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
	return protocol.NFTHelperStatus{AppliedRevision: s.applied.revision, AppliedStateVersion: s.applied.stateVersion,
		RulesetSHA256: s.applied.rulesetSHA, BundleSHA256: s.applied.bundleSHA, Mode: mode, LastError: s.lastError,
		DNSAllowActive: len(s.dns.live), SignatureMode: string(s.trust.Mode())}
}

// verifyStored checks a persisted envelope's signature and canonical form at
// its own issue time; freshness is decided separately by the caller. It uses
// the Ed25519-only floor trust so a high-water mark written before ML-DSA was
// required still protects against rollback; enforceable additionally reports
// whether the envelope passes the full configured trust.
func (s *Server) verifyStored(env protocol.AgentPolicyEnvelope) (b *protocol.AgentPolicyBundle, enforceable bool, err error) {
	var issued struct {
		IssuedAt string `json:"issued_at"`
	}
	if err := json.Unmarshal(env.PayloadJSON, &issued); err != nil {
		return nil, false, err
	}
	at, err := time.Parse(time.RFC3339Nano, issued.IssuedAt)
	if err != nil {
		return nil, false, err
	}
	b, err = s.trust.FloorOnly().VerifyAgentPolicyEnvelope(env, at, s.skew)
	if err != nil {
		return nil, false, err
	}
	if b.NetworkID != s.cfg.NetworkID {
		return nil, false, errors.New("stored policy network_id does not match helper network_id")
	}
	_, fullErr := s.trust.VerifyAgentPolicyEnvelope(env, at, s.skew)
	return b, fullErr == nil, nil
}

// Start performs the cold-start sequence: restore a still-valid signed bundle
// from the HWM sidecar, otherwise load the strict bootstrap guard. It must run
// before the socket is opened.
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var cached *protocol.AgentPolicyBundle
	var cachedEnv protocol.AgentPolicyEnvelope
	raw, err := os.ReadFile(s.cfg.HWMPath)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		s.blocked = true
		s.lastError = "read high-water mark: " + err.Error()
	default:
		if jerr := json.Unmarshal(raw, &cachedEnv); jerr != nil {
			s.blocked = true
			s.lastError = "helper high-water mark corrupt; manual reset required"
			break
		}
		b, enforceable, verr := s.verifyStored(cachedEnv)
		if verr != nil {
			s.blocked = true
			s.lastError = "helper high-water mark invalid (" + verr.Error() + "); manual reset required"
			break
		}
		h := highWaterOf(b, cachedEnv.SHA256)
		s.hwm = &h
		issued, _ := time.Parse(time.RFC3339Nano, b.IssuedAt)
		until, _ := time.Parse(time.RFC3339Nano, b.ValidUntil)
		switch {
		case !enforceable:
			s.lastError = "cached policy lacks a signature required by signature_mode " + string(s.trust.Mode()) + "; strict bootstrap loaded until the agent stages a fresh bundle"
		case issued.After(now.Add(s.skew)):
			s.lastError = "cached policy issued in the future (clock rollback?); strict bootstrap loaded"
		case !until.After(now):
			s.lastError = "cached policy expired; strict bootstrap loaded"
		default:
			cached = b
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
func (s *Server) Stage(ctx context.Context, env protocol.AgentPolicyEnvelope) (*protocol.NFTHelperStageResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.blocked {
		return nil, reject(http.StatusConflict, errors.New("helper high-water mark unavailable; manual reset required"))
	}
	b, err := s.trust.VerifyAgentPolicyEnvelope(env, now, s.skew)
	if err != nil {
		return nil, reject(http.StatusUnprocessableEntity, err)
	}
	if b.NetworkID != s.cfg.NetworkID {
		return nil, reject(http.StatusConflict, errors.New("agent policy network_id does not match helper network_id"))
	}
	if err := checkHighWater(s.hwm, highWaterOf(b, env.SHA256)); err != nil {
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
	s.stage = &staged{id: hex.EncodeToString(idb[:]), env: env, bundle: b, ruleset: rs, created: now}
	return &protocol.NFTHelperStageResponse{StageID: s.stage.id, RulesetSHA256: rs.SHA256, BundleSHA256: env.SHA256,
		PolicyRevision: b.PolicyRevision, StateVersion: b.StateVersion}, nil
}

// Commit applies exactly the staged ruleset identified by (stage_id,
// ruleset_sha256) and advances the durable high-water mark.
func (s *Server) Commit(ctx context.Context, req protocol.NFTHelperCommitRequest) (*protocol.NFTHelperStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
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
		return nil, reject(http.StatusConflict, errors.New("helper high-water mark unavailable; manual reset required"))
	}
	// Re-verify: the bundle may have expired between stage and commit.
	if _, err := s.trust.VerifyAgentPolicyEnvelope(st.env, now, s.skew); err != nil {
		s.stage = nil
		return nil, reject(http.StatusUnprocessableEntity, err)
	}
	next := highWaterOf(st.bundle, st.env.SHA256)
	if err := checkHighWater(s.hwm, next); err != nil {
		s.stage = nil
		return nil, reject(http.StatusConflict, err)
	}
	// The durable high-water mark advances before the kernel load, as in the
	// agent: a failed apply can be retried with the same bundle, but a crash
	// can never re-open a rollback window.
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
	s.lastError = ""
	s.stage = nil
	s.logger.Info("policy committed", "revision", st.bundle.PolicyRevision, "state_version", st.bundle.StateVersion,
		"ruleset_sha256", st.ruleset.SHA256, "dry_run", s.cfg.DryRun)
	st2 := s.statusLocked()
	return &st2, nil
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
