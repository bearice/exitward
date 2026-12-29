package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/dyntriage"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

func (s *Server) registerDynamicTriage(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/exemptions", s.handleListExemptions)
	mux.HandleFunc("POST /api/v1/exemptions", s.handleCreateExemption)
	mux.HandleFunc("DELETE /api/v1/exemptions/{id}", s.handleRevokeExemption)
	mux.HandleFunc("POST /api/v1/exemptions/{id}/revoke", s.handleRevokeExemption)
	mux.HandleFunc("GET /api/v1/networks/{network_id}/triage-settings", s.handleGetTriageSettings)
	mux.HandleFunc("PUT /api/v1/networks/{network_id}/triage-settings", s.handlePutTriageSettings)
	mux.HandleFunc("GET /api/v1/agent-filters", s.handleListAgentFilters)
	mux.HandleFunc("POST /api/v1/agent-filters", s.handleCreateAgentFilter)
	mux.HandleFunc("DELETE /api/v1/agent-filters/{id}", s.handleRevokeAgentFilter)
	mux.HandleFunc("POST /api/v1/agent-filters/{id}/revoke", s.handleRevokeAgentFilter)
	mux.HandleFunc("GET /api/v1/agent/alert-control", s.handleAgentAlertControl)
}

// readNetworks resolves the optional network_id query parameter within scope.
func readNetworks(w http.ResponseWriter, r *http.Request, p *authz.Principal) ([]string, bool) {
	nets := p.AllowedNetworks()
	if qNet := r.URL.Query().Get("network_id"); qNet != "" {
		if err := authz.RequireNetwork(p, authz.CapRead, qNet); err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return nil, false
		}
		nets = []string{qNet}
	}
	return nets, true
}

// writeNetwork picks the body/query network_id, defaulting to the token's
// only network.
func writeNetwork(r *http.Request, p *authz.Principal, bodyNet string) string {
	netID := strings.TrimSpace(bodyNet)
	if q := strings.TrimSpace(r.URL.Query().Get("network_id")); q != "" {
		netID = q
	}
	if netID == "" {
		if nets := p.AllowedNetworks(); len(nets) == 1 {
			netID = nets[0]
		}
	}
	return netID
}

func respondTriage(w http.ResponseWriter, res *policy.TriageResult, err error, createdStatus int) {
	if err != nil {
		writePolicyError(w, err)
		return
	}
	status := createdStatus
	if res.Replayed {
		status = http.StatusOK
		w.Header().Set("Idempotent-Replayed", "true")
	}
	writeJSON(w, status, res)
}

// requirePolicyAdminCap rejects tokens without policy_admin before any store
// probe, so they always see 403 (never a 404 that leaks existence).
func requirePolicyAdminCap(w http.ResponseWriter, p *authz.Principal) bool {
	if !p.HasCapability(authz.CapPolicyAdmin) {
		writePolicyError(w, fmt.Errorf("%w: dynamic triage rules require capability policy_admin", authz.ErrForbidden))
		return false
	}
	return true
}

type revokeBody struct {
	NetworkID         string `json:"network_id"`
	Reason            string `json:"reason"`
	ConfirmationToken string `json:"confirmation_token,omitempty"`
	IdempotencyKey    string `json:"idempotency_key,omitempty"`
}

// locate finds the network owning id within the caller's scope only.
func (s *Server) locate(w http.ResponseWriter, r *http.Request, p *authz.Principal, netID, id, what string,
	get func(networkID, id string) error) (string, bool) {
	if netID != "" {
		return netID, true
	}
	for _, nid := range p.AllowedNetworks() {
		err := get(nid, id)
		if err == nil {
			return nid, true
		}
		if !errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusInternalServerError, err.Error())
			return "", false
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]any{"error": what + " not found", "code": "not_found"})
	return "", false
}

// ---------------------------------------------------------------- flow exemptions

func (s *Server) handleListExemptions(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticateRead(w, r)
	if !ok {
		return
	}
	nets, ok := readNetworks(w, r, p)
	if !ok {
		return
	}
	items, err := s.store.ListFlowExemptions(r.Context(), store.FlowExemptionQuery{
		NetworkIDs: nets, HostID: r.URL.Query().Get("host_id"), IncludeInactive: parseBoolParam(r, "include_inactive"),
		Now: time.Now().UTC(), Limit: parseIntParam(r, "limit", 200),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"exemptions": items, "static_exempt_flows": len(s.cfg.Triage.ExemptFlows), "note": policy.DynamicTriageNote})
}

type createExemptionBody struct {
	NetworkID string `json:"network_id"`
	dyntriage.ExemptionSpec
	Reason            string `json:"reason"`
	ConfirmationToken string `json:"confirmation_token,omitempty"`
	IdempotencyKey    string `json:"idempotency_key,omitempty"`
}

func (s *Server) handleCreateExemption(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticate(w, r)
	if !ok || !s.requirePolicy(w) || !s.checkWriteOrigin(w, r) {
		return
	}
	var body createExemptionBody
	if !decodeBody(w, r, &body) {
		return
	}
	spec := body.ExemptionSpec
	req := policy.TriageRequest{NetworkID: writeNetwork(r, p, body.NetworkID), Exemption: &spec, Reason: body.Reason, ConfirmationToken: body.ConfirmationToken}
	req.IdempotencyKey, req.RequestID = requestMeta(r, body.IdempotencyKey)
	res, err := s.policy.CreateFlowExemption(r.Context(), p, req)
	respondTriage(w, res, err, http.StatusCreated)
}

func (s *Server) handleRevokeExemption(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticate(w, r)
	if !ok || !s.requirePolicy(w) || !s.checkWriteOrigin(w, r) {
		return
	}
	var body revokeBody
	if r.ContentLength != 0 && !decodeBody(w, r, &body) {
		return
	}
	if !requirePolicyAdminCap(w, p) {
		return
	}
	id := r.PathValue("id")
	netID, ok := s.locate(w, r, p, writeNetwork(r, p, body.NetworkID), id, "flow exemption", func(nid, id string) error {
		_, err := s.store.GetFlowExemption(r.Context(), nid, id)
		return err
	})
	if !ok {
		return
	}
	req := policy.TriageRequest{NetworkID: netID, ExemptionID: id, Reason: body.Reason, ConfirmationToken: body.ConfirmationToken}
	req.IdempotencyKey, req.RequestID = requestMeta(r, body.IdempotencyKey)
	res, err := s.policy.RevokeFlowExemption(r.Context(), p, req)
	respondTriage(w, res, err, http.StatusOK)
}

// ---------------------------------------------------------------- triage settings

func (s *Server) handleGetTriageSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticateRead(w, r)
	if !ok {
		return
	}
	netID := r.PathValue("network_id")
	if err := authz.RequireNetwork(p, authz.CapRead, netID); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	view, err := policy.LoadTriageSettingsView(r.Context(), s.store, netID, s.cfg.Triage)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"triage_settings": view, "note": policy.DynamicTriageNote})
}

func (s *Server) handlePutTriageSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticate(w, r)
	if !ok || !s.requirePolicy(w) || !s.checkWriteOrigin(w, r) {
		return
	}
	var body struct {
		Settings       *dyntriage.Overrides `json:"settings"`
		Reason         string               `json:"reason"`
		IdempotencyKey string               `json:"idempotency_key,omitempty"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	req := policy.TriageRequest{NetworkID: r.PathValue("network_id"), Settings: body.Settings, Reason: body.Reason}
	req.IdempotencyKey, req.RequestID = requestMeta(r, body.IdempotencyKey)
	res, err := s.policy.UpdateTriageSettings(r.Context(), p, req)
	respondTriage(w, res, err, http.StatusOK)
}

// ---------------------------------------------------------------- agent alert filters

func (s *Server) handleListAgentFilters(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticateRead(w, r)
	if !ok {
		return
	}
	nets, ok := readNetworks(w, r, p)
	if !ok {
		return
	}
	items, err := s.store.ListAgentAlertFilters(r.Context(), store.AgentAlertFilterQuery{
		NetworkIDs: nets, IncludeInactive: parseBoolParam(r, "include_inactive"), Limit: parseIntParam(r, "limit", 200),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"filters": items, "note": "Agents with alert_control.sync_from_server pull active filters and apply them after their static alert_control.filters."})
}

type createAgentFilterBody struct {
	NetworkID string `json:"network_id"`
	dyntriage.AlertFilterSpec
	Reason            string `json:"reason"`
	ConfirmationToken string `json:"confirmation_token,omitempty"`
	IdempotencyKey    string `json:"idempotency_key,omitempty"`
}

func (s *Server) handleCreateAgentFilter(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticate(w, r)
	if !ok || !s.requirePolicy(w) || !s.checkWriteOrigin(w, r) {
		return
	}
	var body createAgentFilterBody
	if !decodeBody(w, r, &body) {
		return
	}
	spec := body.AlertFilterSpec
	req := policy.TriageRequest{NetworkID: writeNetwork(r, p, body.NetworkID), AlertFilter: &spec, Reason: body.Reason, ConfirmationToken: body.ConfirmationToken}
	req.IdempotencyKey, req.RequestID = requestMeta(r, body.IdempotencyKey)
	res, err := s.policy.CreateAgentAlertFilter(r.Context(), p, req)
	respondTriage(w, res, err, http.StatusCreated)
}

func (s *Server) handleRevokeAgentFilter(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticate(w, r)
	if !ok || !s.requirePolicy(w) || !s.checkWriteOrigin(w, r) {
		return
	}
	var body revokeBody
	if r.ContentLength != 0 && !decodeBody(w, r, &body) {
		return
	}
	if !requirePolicyAdminCap(w, p) {
		return
	}
	id := r.PathValue("id")
	netID, ok := s.locate(w, r, p, writeNetwork(r, p, body.NetworkID), id, "agent alert filter", func(nid, id string) error {
		_, err := s.store.GetAgentAlertFilter(r.Context(), nid, id)
		return err
	})
	if !ok {
		return
	}
	req := policy.TriageRequest{NetworkID: netID, AlertFilterID: id, Reason: body.Reason, ConfirmationToken: body.ConfirmationToken}
	req.IdempotencyKey, req.RequestID = requestMeta(r, body.IdempotencyKey)
	res, err := s.policy.RevokeAgentAlertFilter(r.Context(), p, req)
	respondTriage(w, res, err, http.StatusOK)
}

// handleAgentAlertControl serves the agent's network's active alert filters.
// Authenticated by the agent bearer token and strictly scoped to its
// network; supports If-None-Match revalidation on the content digest.
func (s *Server) handleAgentAlertControl(w http.ResponseWriter, r *http.Request) {
	agent, err := s.auth.AuthenticateAgent(authz.ExtractBearer(r.Header.Get("Authorization")))
	if err != nil || agent == nil || agent.Revoked {
		writeError(w, http.StatusUnauthorized, "unauthorized agent")
		return
	}
	recs, err := s.store.ListActiveAgentAlertFilters(r.Context(), agent.NetworkID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	filters := make([]protocol.AlertControlFilter, 0, len(recs))
	for _, rec := range recs {
		rule := dyntriage.RecordRule(rec)
		filters = append(filters, protocol.AlertControlFilter{ID: rec.ID, Name: rule.Name, Reason: rule.Reason, Action: rule.Action, SID: rule.SID,
			SignatureExact: rule.SignatureExact, DomainExact: rule.DomainExact, DomainSuffix: rule.DomainSuffix, SrcCIDRs: rule.SrcCIDRs,
			DstPorts: rule.DstPorts, L4Proto: rule.L4Proto, WindowSec: rule.WindowSec})
	}
	sum := protocol.AlertFiltersDigest(filters)
	etag := `"` + sum + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "no-cache")
	if inm := r.Header.Get("If-None-Match"); inm != "" {
		for _, tag := range strings.Split(inm, ",") {
			if t := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(tag), "W/")); t == etag || t == "*" {
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}
	}
	writeJSON(w, http.StatusOK, protocol.AlertControlSnapshot{NetworkID: agent.NetworkID, Filters: filters, SHA256: sum, ETag: etag, GeneratedAt: time.Now().UTC()})
}
