package api

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/gatewayhealth"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
	"github.com/bearice/exitward/internal/version"
	"github.com/bearice/exitward/internal/web"
)

type Server struct {
	cfg           *config.ServerConfig
	store         store.Store
	auth          *authz.Authorizer
	correlator    *correlator.Engine
	mcpHandler    http.Handler
	policy        *policy.Service
	agentPolicies agentPolicyCache
	enricher      Enqueuer
}

// Enqueuer is the enrichment queue surface used by the triage endpoint.
type Enqueuer interface {
	Enqueue(targetType, target string, force bool) bool
}

// WithPolicy enables the Phase 2 write, preview, and revision endpoints.
func (s *Server) WithPolicy(svc *policy.Service) *Server { s.policy = svc; return s }

// WithEnricher enables on-demand re-enrichment from the triage endpoint.
func (s *Server) WithEnricher(e Enqueuer) *Server { s.enricher = e; return s }

func NewServer(cfg *config.ServerConfig, st store.Store, auth *authz.Authorizer, cor *correlator.Engine, mcpHandler http.Handler) *Server {
	return &Server{
		cfg:        cfg,
		store:      st,
		auth:       auth,
		correlator: cor,
		mcpHandler: mcpHandler,
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	mux.HandleFunc("POST /api/v1/ingest", s.handleIngest)
	mux.HandleFunc("GET /api/v1/gateways", s.handleListGateways)
	mux.HandleFunc("GET /api/v1/hosts", s.handleListHosts)
	mux.HandleFunc("GET /api/v1/hosts/{network_id}/{host_id}", s.handleGetHost)
	mux.HandleFunc("GET /api/v1/hosts/{network_id}/{host_id}/baselines", s.handleHostBaselines)
	mux.HandleFunc("GET /api/v1/flows", s.handleListFlows)
	mux.HandleFunc("GET /api/v1/reviews", s.handleListReviews)
	mux.HandleFunc("GET /api/v1/reviews/{id}", s.handleGetReview)
	s.registerReviewGroups(mux)
	mux.HandleFunc("GET /api/v1/policies", s.handleListPolicies)
	mux.HandleFunc("GET /api/v1/audit", s.handleListAudit)
	mux.HandleFunc("GET /api/v1/system/stats", s.handleSystemStats)
	s.registerPhase2(mux)
	if s.mcpHandler != nil {
		mux.Handle("/mcp", s.mcpHandler)
	}
	mux.Handle("/", web.Handler())
	return slowRequests(mux, SlowRequestThreshold)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"driver":  s.store.Driver(),
		"version": version.Version,
	})
}

func (s *Server) handleIngest(w http.ResponseWriter, r *http.Request) {
	agent, err := s.auth.AuthenticateAgent(authz.ExtractBearer(r.Header.Get("Authorization")))
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized agent")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.Limits.MaxIngestBodyBytes)
	var reader io.Reader = r.Body
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(r.Body)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid gzip body")
			return
		}
		defer gz.Close()
		reader = io.LimitReader(gz, s.cfg.Limits.MaxIngestDecompressedBytes+1)
	}

	raw, err := io.ReadAll(reader)
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "ingest body exceeds limit")
		return
	}
	if int64(len(raw)) > s.cfg.Limits.MaxIngestDecompressedBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "decompressed ingest payload exceeds limit")
		return
	}

	var batch protocol.IngestBatch
	if err := json.Unmarshal(raw, &batch); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json batch")
		return
	}

	if err := batch.Validate(s.cfg.Limits.MaxEventsPerBatch, s.cfg.Limits.MaxDNSAnswersPerEvent); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	resp, err := s.correlator.ProcessBatch(r.Context(), agent, &batch)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrPayloadMismatch), errors.Is(err, store.ErrBatchPruned):
			writeError(w, http.StatusConflict, err.Error())
		case errors.Is(err, store.ErrBatchInProgress):
			writeError(w, http.StatusServiceUnavailable, err.Error())
		default:
			// Transient storage/processing errors return 503 so agent retries without data loss.
			writeError(w, http.StatusServiceUnavailable, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) authenticateRead(w http.ResponseWriter, r *http.Request) (*authz.Principal, bool) {
	p, err := s.auth.AuthenticateAPI(authz.ExtractBearer(r.Header.Get("Authorization")), time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return nil, false
	}
	if err := authz.RequireCap(p, authz.CapRead); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return nil, false
	}
	return p, true
}

func (s *Server) handleListGateways(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticateRead(w, r)
	if !ok {
		return
	}
	agents, err := s.store.ListAgents(r.Context(), p.AllowedNetworks())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": gatewayhealth.List(agents, time.Now().UTC())})
}

func (s *Server) handleListHosts(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticateRead(w, r)
	if !ok {
		return
	}
	limit := parseIntParam(r, "limit", 50)
	nets := p.AllowedNetworks()
	if want := r.URL.Query().Get("network_id"); want != "" {
		if err := authz.RequireNetwork(p, authz.CapRead, want); err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		nets = []string{want}
	}
	hosts, err := s.store.ListHosts(r.Context(), nets, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": hosts})
}

// handleGetHost returns the exact current record of one host (read + network
// scope), so clients can edit against a fresh updated_at precondition.
func (s *Server) handleGetHost(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticateRead(w, r)
	if !ok {
		return
	}
	netID := r.PathValue("network_id")
	if err := authz.RequireNetwork(p, authz.CapRead, netID); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	h, err := s.store.GetHostSummary(r.Context(), netID, r.PathValue("host_id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "host not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"host": h})
}

func (s *Server) handleHostBaselines(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticateRead(w, r)
	if !ok {
		return
	}
	netID := r.PathValue("network_id")
	hostID := r.PathValue("host_id")
	if err := authz.RequireNetwork(p, authz.CapRead, netID); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	items, err := s.store.ListBaselines(r.Context(), store.BaselineQuery{
		NetworkIDs: []string{netID},
		HostID:     hostID,
		TargetType: r.URL.Query().Get("target_type"),
		Search:     r.URL.Query().Get("search"),
		Limit:      parseIntParam(r, "limit", 50),
		Offset:     parseIntParam(r, "offset", 0),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"baselines": items})
}

func (s *Server) handleListFlows(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticateRead(w, r)
	if !ok {
		return
	}
	nets := p.AllowedNetworks()
	if qNet := r.URL.Query().Get("network_id"); qNet != "" {
		if err := authz.RequireNetwork(p, authz.CapRead, qNet); err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		nets = []string{qNet}
	}
	flows, err := store.ListFlowTimelineBounded(r.Context(), s.store, store.FlowTimelineQuery{
		NetworkIDs: nets,
		HostID:     r.URL.Query().Get("host_id"),
		Target:     r.URL.Query().Get("target"),
		Limit:      parseIntParam(r, "limit", 50),
		Offset:     parseIntParam(r, "offset", 0),
	}, store.FlowTimelineReadTimeout)
	if errors.Is(err, store.ErrReadTimeout) {
		writeError(w, http.StatusGatewayTimeout, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"flows": flows})
}

func (s *Server) handleListReviews(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticateRead(w, r)
	if !ok {
		return
	}
	nets := p.AllowedNetworks()
	if qNet := r.URL.Query().Get("network_id"); qNet != "" {
		if err := authz.RequireNetwork(p, authz.CapRead, qNet); err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		nets = []string{qNet}
	}
	q := store.ReviewQuery{NetworkIDs: nets}
	// Strict filters: status (exact or alias), host_id, target_type, every
	// GET /api/v1/reviews/groups drill-down filter, min_risk/limit/offset.
	if !reviewListFilters(w, r, &q) {
		return
	}
	items, err := s.store.ListReviewItems(r.Context(), q)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := map[string]any{"items": items}
	if r.URL.Query().Get("with_total") == "1" {
		total, err := s.store.CountReviewItems(r.Context(), q)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		out["total_count"] = total
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetReview(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticateRead(w, r)
	if !ok {
		return
	}
	detail, err := s.store.GetReviewDetail(r.Context(), p.AllowedNetworks(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "review not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleListPolicies(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticateRead(w, r)
	if !ok {
		return
	}
	rules, err := s.store.ListPolicyRules(r.Context(), p.AllowedNetworks(), r.URL.Query().Get("scope_type"), r.URL.Query().Get("scope_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticateRead(w, r)
	if !ok {
		return
	}
	logs, err := s.store.ListAuditLog(r.Context(), p.AllowedNetworks(), parseIntParam(r, "limit", 50))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"audit": logs})
}

func parseIntParam(r *http.Request, key string, def int) int {
	v := r.URL.Query().Get(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
