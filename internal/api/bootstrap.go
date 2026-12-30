package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/store"
)

func (s *Server) handleBootstrapAllowlist(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticate(w, r)
	if !ok || !s.requirePolicy(w) || !s.checkWriteOrigin(w, r) {
		return
	}
	var body struct {
		policy.HostBootstrapSpec
		Reason            string `json:"reason"`
		DryRun            bool   `json:"dry_run"`
		ConfirmationToken string `json:"confirmation_token"`
		IdempotencyKey    string `json:"idempotency_key"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	req := policy.BootstrapRequest{NetworkID: r.PathValue("network_id"), HostBootstrapSpec: body.HostBootstrapSpec, Reason: body.Reason, ConfirmationToken: body.ConfirmationToken, IdempotencyKey: strings.TrimSpace(r.Header.Get("Idempotency-Key")), RequestID: strings.TrimSpace(r.Header.Get("X-Request-ID"))}
	if req.IdempotencyKey == "" {
		req.IdempotencyKey = body.IdempotencyKey
	}
	req.HostID = r.PathValue("host_id")
	if req.RequestID == "" {
		req.RequestID = store.NewID()
	}
	res, err := s.policy.BootstrapAllowlist(r.Context(), p, req, body.DryRun)
	var confirm *policy.BootstrapConfirmationRequiredError
	if errors.As(err, &confirm) {
		writeJSON(w, http.StatusPreconditionRequired, map[string]any{"error": err.Error(), "code": "confirmation_required", "preview": confirm.Result})
		return
	}
	if err != nil {
		writePolicyError(w, err)
		return
	}
	if res.Replayed {
		w.Header().Set("Idempotent-Replayed", "true")
	}
	writeJSON(w, http.StatusOK, res)
}
