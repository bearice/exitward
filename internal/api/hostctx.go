package api

import (
	"errors"
	"net/http"

	"github.com/bearice/exitward/internal/hostctx"
	"github.com/bearice/exitward/internal/policy"
)

// handlePutHostContext replaces a host's structured advisory context (and
// optionally its notes). Allowed on static and observed hosts alike for
// triage or policy_admin tokens; never changes egress policy.
func (s *Server) handlePutHostContext(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticate(w, r)
	if !ok || !s.requirePolicy(w) || !s.checkWriteOrigin(w, r) {
		return
	}
	netID := r.PathValue("network_id")
	// Capability/scope check before any store probe (403, never a 404 leak).
	if err := policy.AuthorizeHostContext(p, netID); err != nil {
		writePolicyError(w, err)
		return
	}
	var body struct {
		Context                *hostctx.Context `json:"context"`
		Notes                  *string          `json:"notes,omitempty"`
		ExpectedContextVersion *int64           `json:"expected_context_version,omitempty"`
		Reason                 string           `json:"reason"`
		IdempotencyKey         string           `json:"idempotency_key,omitempty"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	req := policy.HostContextRequest{
		NetworkID: netID, HostID: r.PathValue("host_id"), Context: body.Context, Notes: body.Notes,
		ExpectedContextVersion: body.ExpectedContextVersion, Reason: body.Reason,
	}
	req.IdempotencyKey, req.RequestID = requestMeta(r, body.IdempotencyKey)
	res, err := s.policy.UpdateHostContext(r.Context(), p, req)
	if err != nil {
		if errors.Is(err, hostctx.ErrInvalid) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "code": "invalid"})
			return
		}
		writePolicyError(w, err)
		return
	}
	if res.Replayed {
		w.Header().Set("Idempotent-Replayed", "true")
	}
	writeJSON(w, http.StatusOK, res)
}
