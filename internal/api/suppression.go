package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/store"
	"github.com/bearice/exitward/internal/suppression"
)

func (s *Server) registerSuppressions(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/suppressions", s.handleListSuppressions)
	mux.HandleFunc("POST /api/v1/suppressions", s.handleCreateSuppression)
	mux.HandleFunc("POST /api/v1/reviews/bulk-dismiss", s.handleBulkDismissReviews)
	mux.HandleFunc("DELETE /api/v1/suppressions/{id}", s.handleRevokeSuppression)
	mux.HandleFunc("POST /api/v1/suppressions/{id}/revoke", s.handleRevokeSuppression)
	mux.HandleFunc("GET /api/v1/hosts/{network_id}/{host_id}/signals", s.handleHostSignals)
}

func parseBoolParam(r *http.Request, key string) bool {
	switch strings.ToLower(strings.TrimSpace(r.URL.Query().Get(key))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func (s *Server) handleListSuppressions(w http.ResponseWriter, r *http.Request) {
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
	items, err := s.store.ListSignalSuppressions(r.Context(), store.SignalSuppressionQuery{
		NetworkIDs:      nets,
		HostID:          r.URL.Query().Get("host_id"),
		IncludeInactive: parseBoolParam(r, "include_inactive"),
		Now:             time.Now().UTC(),
		Limit:           parseIntParam(r, "limit", 200),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"suppressions": items, "note": policy.SuppressionNote})
}

type createSuppressionBody struct {
	NetworkID string `json:"network_id"`
	suppression.Spec
	DismissReviewID   string `json:"dismiss_review_id,omitempty"`
	Reason            string `json:"reason"`
	ConfirmationToken string `json:"confirmation_token,omitempty"`
	IdempotencyKey    string `json:"idempotency_key,omitempty"`
}

func requestMeta(r *http.Request, bodyKey string) (idem, reqID string) {
	idem = bodyKey
	if k := strings.TrimSpace(r.Header.Get("Idempotency-Key")); k != "" {
		idem = k
	}
	reqID = strings.TrimSpace(r.Header.Get("X-Request-ID"))
	if reqID == "" {
		reqID = store.NewID()
	}
	return idem, reqID
}

func (s *Server) handleCreateSuppression(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticate(w, r)
	if !ok || !s.requirePolicy(w) || !s.checkWriteOrigin(w, r) {
		return
	}
	var body createSuppressionBody
	if !decodeBody(w, r, &body) {
		return
	}
	netID := strings.TrimSpace(body.NetworkID)
	if netID == "" {
		if nets := p.AllowedNetworks(); len(nets) == 1 {
			netID = nets[0]
		}
	}
	spec := body.Spec
	req := policy.SuppressionRequest{NetworkID: netID, Suppression: &spec, DismissReviewID: body.DismissReviewID,
		Reason: body.Reason, ConfirmationToken: body.ConfirmationToken}
	req.IdempotencyKey, req.RequestID = requestMeta(r, body.IdempotencyKey)
	res, err := s.policy.CreateSuppression(r.Context(), p, req)
	if err != nil {
		writePolicyError(w, err)
		return
	}
	status := http.StatusCreated
	if res.Replayed {
		status = http.StatusOK
		w.Header().Set("Idempotent-Replayed", "true")
	}
	writeJSON(w, status, res)
}

func (s *Server) handleRevokeSuppression(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticate(w, r)
	if !ok || !s.requirePolicy(w) || !s.checkWriteOrigin(w, r) {
		return
	}
	var body struct {
		NetworkID         string `json:"network_id"`
		Reason            string `json:"reason"`
		ConfirmationToken string `json:"confirmation_token,omitempty"`
		IdempotencyKey    string `json:"idempotency_key,omitempty"`
	}
	if r.ContentLength != 0 {
		if !decodeBody(w, r, &body) {
			return
		}
	}
	// Capability check before any store probe so tokens without write caps
	// always see 403 (never a 404 that leaks existence across networks).
	if !p.HasCapability(authz.CapTriage) && !p.HasCapability(authz.CapPolicyAdmin) {
		writePolicyError(w, fmt.Errorf("%w: signal suppressions require capability triage or policy_admin", authz.ErrForbidden))
		return
	}
	id := r.PathValue("id")
	netID := strings.TrimSpace(body.NetworkID)
	if q := strings.TrimSpace(r.URL.Query().Get("network_id")); q != "" {
		netID = q
	}
	if netID == "" {
		// Locate the suppression within the caller's scope only.
		for _, nid := range p.AllowedNetworks() {
			if _, err := s.store.GetSignalSuppression(r.Context(), nid, id); err == nil {
				netID = nid
				break
			} else if !errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		if netID == "" {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "suppression not found", "code": "not_found"})
			return
		}
	}
	req := policy.SuppressionRequest{NetworkID: netID, SuppressionID: id, Reason: body.Reason, ConfirmationToken: body.ConfirmationToken}
	req.IdempotencyKey, req.RequestID = requestMeta(r, body.IdempotencyKey)
	res, err := s.policy.RevokeSuppression(r.Context(), p, req)
	if err != nil {
		writePolicyError(w, err)
		return
	}
	if res.Replayed {
		w.Header().Set("Idempotent-Replayed", "true")
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleHostSignals(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticateRead(w, r)
	if !ok {
		return
	}
	netID := r.PathValue("network_id")
	if err := authz.RequireNetwork(p, authz.CapRead, netID); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	items, err := s.store.ListExternalSignalsForHost(r.Context(), netID, r.PathValue("host_id"),
		parseIntParam(r, "limit", 50), parseBoolParam(r, "include_suppressed"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"signals": items})
}

type bulkDismissBody struct {
	NetworkID           string                    `json:"network_id"`
	ReviewIDs           []string                  `json:"review_ids,omitempty"`
	Filter              *policy.BulkDismissFilter `json:"filter,omitempty"`
	ConfirmAllInNetwork bool                      `json:"confirm_all_in_network,omitempty"`
	Limit               int                       `json:"limit,omitempty"`
	ExpectedCount       int                       `json:"expected_count,omitempty"`
	DryRun              bool                      `json:"dry_run,omitempty"`
	Reason              string                    `json:"reason"`
	ConfirmationToken   string                    `json:"confirmation_token,omitempty"`
	IdempotencyKey      string                    `json:"idempotency_key,omitempty"`
	// ExpectedSelectionDigest is the dry run's selection_digest; execution
	// returns 409 selection_changed if the exact rows drifted.
	ExpectedSelectionDigest string `json:"expected_selection_digest,omitempty"`
}

// handleBulkDismissReviews: POST /api/v1/reviews/bulk-dismiss. Dismiss-only;
// dry_run returns the exact selection with zero writes.
func (s *Server) handleBulkDismissReviews(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticate(w, r)
	if !ok || !s.requirePolicy(w) || !s.checkWriteOrigin(w, r) {
		return
	}
	var body bulkDismissBody
	if !decodeBody(w, r, &body) {
		return
	}
	netID := strings.TrimSpace(body.NetworkID)
	if netID == "" {
		if nets := p.AllowedNetworks(); len(nets) == 1 {
			netID = nets[0]
		}
	}
	req := policy.BulkDismissRequest{NetworkID: netID, ReviewIDs: body.ReviewIDs, Filter: body.Filter,
		ConfirmAllInNetwork: body.ConfirmAllInNetwork, Limit: body.Limit, ExpectedCount: body.ExpectedCount,
		Reason: body.Reason, DryRun: body.DryRun, ConfirmationToken: body.ConfirmationToken,
		ExpectedSelectionDigest: body.ExpectedSelectionDigest}
	req.IdempotencyKey, req.RequestID = requestMeta(r, body.IdempotencyKey)
	res, err := s.policy.BulkDismissReviews(r.Context(), p, req)
	if err != nil {
		writePolicyError(w, err)
		return
	}
	if res.Replayed {
		w.Header().Set("Idempotent-Replayed", "true")
	}
	writeJSON(w, http.StatusOK, res)
}
