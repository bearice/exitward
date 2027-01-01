package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/store"
)

const maxWriteBody = 64 << 10

func (s *Server) registerPhase2(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/whoami", s.handleWhoAmI)
	mux.HandleFunc("GET /api/v1/revisions/latest", s.handleLatestRevision)
	mux.HandleFunc("GET /api/v1/agent/policy", s.handleAgentPolicy)
	mux.HandleFunc("POST /api/v1/policies/preview", s.handlePreview)
	mux.HandleFunc("POST /api/v1/policies", s.handleCreatePolicy)
	mux.HandleFunc("DELETE /api/v1/policies/{id}", s.handleRevokePolicy)
	mux.HandleFunc("POST /api/v1/reviews/{id}/resolve", s.handleResolveReview)
	mux.HandleFunc("POST /api/v1/reviews/{id}/triage", s.handleTriageReview)
	mux.HandleFunc("POST /api/v1/hosts/{network_id}/{host_id}/mode", s.handleSetHostMode)
	mux.HandleFunc("POST /api/v1/hosts/{network_id}/{host_id}/bootstrap-allowlist", s.handleBootstrapAllowlist)
	s.registerSuppressions(mux)
	s.registerDynamicTriage(mux)
	mux.HandleFunc("POST /api/v1/hosts/{network_id}/{host_id}/merge", s.handleMergeHost)
	mux.HandleFunc("POST /api/v1/hosts/{network_id}/{host_id}/profile", s.handleUpdateHost)
	mux.HandleFunc("POST /api/v1/hosts", s.handleCreateHost)
	mux.HandleFunc("PUT /api/v1/hosts/{network_id}/{host_id}/bindings", s.handleSetHostBindings)
	mux.HandleFunc("DELETE /api/v1/hosts/{network_id}/{host_id}", s.handleDeleteHost)
	mux.HandleFunc("PUT /api/v1/hosts/{network_id}/{host_id}/context", s.handlePutHostContext)
}

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) (*authz.Principal, bool) {
	p, err := s.auth.AuthenticateAPI(authz.ExtractBearer(r.Header.Get("Authorization")), time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return nil, false
	}
	return p, true
}

// checkWriteOrigin rejects browser-originated writes from untrusted origins.
// Bearer tokens are never sent as ambient credentials, but Origin is still
// enforced as defense in depth for any cross-site request carrying one.
func (s *Server) checkWriteOrigin(w http.ResponseWriter, r *http.Request) bool {
	origin := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/")
	if origin == "" {
		return true
	}
	if u, err := url.Parse(origin); err == nil && u.Host != "" && strings.EqualFold(u.Host, r.Host) {
		return true
	}
	for _, o := range s.cfg.TrustedOrigins {
		if strings.EqualFold(strings.TrimRight(strings.TrimSpace(o), "/"), origin) {
			return true
		}
	}
	writeError(w, http.StatusForbidden, "forbidden origin")
	return false
}

func (s *Server) requirePolicy(w http.ResponseWriter) bool {
	if s.policy == nil {
		writeError(w, http.StatusServiceUnavailable, "policy service not configured")
		return false
	}
	return true
}

func decodeBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxWriteBody)
	b, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return false
	}
	trimmed := strings.TrimSpace(string(b))
	if len(trimmed) == 0 {
		b = []byte("{}")
	} else if trimmed[0] != '{' {
		// Every write body is one JSON object: a top-level null, array,
		// string, number or boolean would otherwise decode as "no fields"
		// (null) or fail with a confusing type error.
		writeError(w, http.StatusBadRequest, "invalid json body: the request body must be a JSON object")
		return false
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body: "+err.Error())
		return false
	}
	// Exactly one JSON value: `{...} {}` or trailing garbage is rejected
	// before any mutation or audit happens.
	if _, err := dec.Token(); err != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid json body: unexpected data after the JSON value")
		return false
	}
	return true
}

// writeMeta carries transport-level write metadata accepted by every endpoint.
type writeMeta struct {
	Reason            string `json:"reason,omitempty"`
	ConfirmationToken string `json:"confirmation_token,omitempty"`
	IdempotencyKey    string `json:"idempotency_key,omitempty"`
	AssessmentID      string `json:"assessment_id,omitempty"`
}

func (m writeMeta) apply(r *http.Request, req *policy.Request) {
	req.Reason = m.Reason
	req.AssessmentID = m.AssessmentID
	req.ConfirmationToken = m.ConfirmationToken
	req.IdempotencyKey = m.IdempotencyKey
	if k := strings.TrimSpace(r.Header.Get("Idempotency-Key")); k != "" {
		req.IdempotencyKey = k
	}
	req.RequestID = strings.TrimSpace(r.Header.Get("X-Request-ID"))
	if req.RequestID == "" {
		req.RequestID = store.NewID()
	}
}

// writePolicyError maps policy/store/authz errors onto HTTP semantics.
func writePolicyError(w http.ResponseWriter, err error) {
	var cre *policy.ConfirmationRequiredError
	switch {
	case errors.As(err, &cre):
		writeJSON(w, http.StatusPreconditionRequired, map[string]any{"error": err.Error(), "code": "confirmation_required", "preview": cre.Preview})
	case errors.Is(err, authz.ErrUnauthenticated):
		writeError(w, http.StatusUnauthorized, "unauthorized")
	case errors.Is(err, authz.ErrForbidden), errors.Is(err, policy.ErrProtectedHost), errors.Is(err, policy.ErrProtectedMerge):
		writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error(), "code": errCode(err)})
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error(), "code": "not_found"})
	case errors.Is(err, policy.ErrInvalid):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "code": "invalid"})
	case errors.Is(err, policy.ErrRenewalCap):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error(), "code": "renewal_cap"})
	case errors.Is(err, store.ErrIdempotencyConflict), errors.Is(err, store.ErrStaleReview), errors.Is(err, store.ErrStateConflict),
		errors.Is(err, policy.ErrConfirmationInvalid), errors.Is(err, store.ErrNonceReused), errors.Is(err, policy.ErrDenyShadow),
		errors.Is(err, policy.ErrHostChanged), errors.Is(err, policy.ErrSelectionChanged), errors.Is(err, policy.ErrCandidateDrift),
		errors.Is(err, store.ErrBindingConflict), errors.Is(err, store.ErrHostExists), errors.Is(err, policy.ErrHostInUse):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "code": errCode(err)})
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

func errCode(err error) string {
	switch {
	case errors.Is(err, policy.ErrProtectedHost), errors.Is(err, policy.ErrProtectedMerge):
		return "protected_host"
	case errors.Is(err, store.ErrIdempotencyConflict):
		return "idempotency_conflict"
	case errors.Is(err, store.ErrStaleReview):
		return "stale_review"
	case errors.Is(err, policy.ErrHostChanged):
		return "stale_host"
	case errors.Is(err, policy.ErrSelectionChanged):
		return "selection_changed"
	case errors.Is(err, store.ErrStateConflict):
		return "state_conflict"
	case errors.Is(err, policy.ErrConfirmationInvalid):
		return "confirmation_invalid"
	case errors.Is(err, store.ErrNonceReused):
		return "confirmation_reused"
	case errors.Is(err, policy.ErrDenyShadow):
		return "deny_shadow"
	case errors.Is(err, store.ErrBindingConflict):
		return "binding_conflict"
	case errors.Is(err, store.ErrHostExists):
		return "host_exists"
	case errors.Is(err, policy.ErrHostInUse):
		return "host_in_use"
	case errors.Is(err, authz.ErrForbidden):
		return "forbidden"
	}
	return "error"
}

func capsOf(p *authz.Principal) []string {
	out := []string{}
	for _, c := range []authz.Capability{authz.CapRead, authz.CapTriage, authz.CapGrantTemp, authz.CapPolicyAdmin, authz.CapOverrideDeny, authz.CapModeAdmin} {
		if p.HasCapability(c) {
			out = append(out, string(c))
		}
	}
	return out
}

func (s *Server) handleWhoAmI(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	resp := map[string]any{
		"principal":    p.Name,
		"token_id":     p.TokenID,
		"networks":     p.AllowedNetworks(),
		"capabilities": capsOf(p),
		"phase":        2,
		"policy_note":  policy.DesiredOnlyNote,
		"features": map[string]bool{
			"policy_writes":       s.policy != nil,
			"signal_suppressions": s.policy != nil,
			"dynamic_triage":      s.policy != nil,
			"dynamic_hosts":       s.policy != nil,
			"bulk_review_dismiss": s.policy != nil,
			"enrichment":          s.enricher != nil,
			"llm_triage":          s.cfg.LLM.Enabled,
		},
	}
	if s.policy != nil {
		resp["policy_key_id"] = s.policy.Signer().KeyID()
		resp["policy_mldsa65_key_id"] = s.policy.Signer().MLDSA65KeyID()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleLatestRevision(w http.ResponseWriter, r *http.Request) {
	if !s.requirePolicy(w) {
		return
	}
	bearer := authz.ExtractBearer(r.Header.Get("Authorization"))
	netID := strings.TrimSpace(r.URL.Query().Get("network_id"))
	if ag, err := s.auth.AuthenticateAgent(bearer); err == nil {
		if netID == "" {
			netID = ag.NetworkID
		}
		if netID != ag.NetworkID {
			writeError(w, http.StatusForbidden, "agent may only read its own network revision")
			return
		}
	} else {
		p, err := s.auth.AuthenticateAPI(bearer, time.Now().UTC())
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if netID == "" {
			if nets := p.AllowedNetworks(); len(nets) == 1 {
				netID = nets[0]
			}
		}
		if err := authz.RequireNetwork(p, authz.CapRead, netID); err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
	}
	signer := s.policy.Signer()
	resp := map[string]any{
		"network_id":     netID,
		"algorithm":      "ed25519",
		"key_id":         signer.KeyID(),
		"public_key_b64": signer.PublicKeyBase64(),
		"public_key":     signer.PublicKeyBase64(),
		"note":           policy.DesiredOnlyNote,
		// Additive: both signing keys. Every revision and agent policy
		// bundle carries an Ed25519 and an ML-DSA-65 signature.
		"algorithms":             []string{policy.AlgorithmEd25519, policy.AlgorithmMLDSA65},
		"mldsa65_key_id":         signer.MLDSA65KeyID(),
		"mldsa65_public_key_b64": signer.MLDSA65PublicKeyBase64(),
		"signing_keys":           signer.PublicKeys(),
	}
	rev, err := s.policy.LatestRevision(r.Context(), netID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		resp["revision"] = 0
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	default:
		resp["revision"] = rev
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handlePreview(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticate(w, r)
	if !ok || !s.requirePolicy(w) || !s.checkWriteOrigin(w, r) {
		return
	}
	var req policy.Request
	if !decodeBody(w, r, &req) {
		return
	}
	pv, err := s.policy.Preview(r.Context(), p, req)
	if err != nil {
		writePolicyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, pv)
}

type createPolicyBody struct {
	Operation string           `json:"operation"` // "upsert_rule" (default) | "grant_temp"
	NetworkID string           `json:"network_id"`
	Rule      *policy.RuleSpec `json:"rule"`
	writeMeta
}

func (s *Server) handleCreatePolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticate(w, r)
	if !ok || !s.requirePolicy(w) || !s.checkWriteOrigin(w, r) {
		return
	}
	var body createPolicyBody
	if !decodeBody(w, r, &body) {
		return
	}
	op := body.Operation
	if op == "" {
		op = policy.OpUpsertRule
	}
	if op != policy.OpUpsertRule && op != policy.OpGrantTemp {
		writeError(w, http.StatusBadRequest, "operation must be upsert_rule or grant_temp")
		return
	}
	req := policy.Request{Operation: op, NetworkID: body.NetworkID, Rule: body.Rule}
	body.writeMeta.apply(r, &req)
	s.applyAndRespond(w, r, p, req, http.StatusCreated)
}

func (s *Server) applyAndRespond(w http.ResponseWriter, r *http.Request, p *authz.Principal, req policy.Request, okStatus int) {
	res, err := s.policy.Apply(r.Context(), p, req)
	if err != nil {
		writePolicyError(w, err)
		return
	}
	if res.Replayed {
		okStatus = http.StatusOK
		w.Header().Set("Idempotent-Replayed", "true")
	}
	writeJSON(w, okStatus, res)
}

func (s *Server) handleRevokePolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticate(w, r)
	if !ok || !s.requirePolicy(w) || !s.checkWriteOrigin(w, r) {
		return
	}
	var meta struct {
		NetworkID string `json:"network_id"`
		writeMeta
	}
	if r.ContentLength != 0 {
		if !decodeBody(w, r, &meta) {
			return
		}
	}
	netID := meta.NetworkID
	if q := r.URL.Query().Get("network_id"); q != "" {
		netID = q
	}
	ruleID := r.PathValue("id")
	if netID == "" {
		// Locate the rule within the caller's scope only.
		rules, err := s.store.ListPolicyRules(r.Context(), p.AllowedNetworks(), "", "")
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		for _, ru := range rules {
			if ru.ID == ruleID {
				netID = ru.NetworkID
			}
		}
		if netID == "" {
			writeError(w, http.StatusNotFound, "rule not found")
			return
		}
	}
	req := policy.Request{Operation: policy.OpRevokeRule, NetworkID: netID, RuleID: ruleID}
	meta.writeMeta.apply(r, &req)
	s.applyAndRespond(w, r, p, req, http.StatusOK)
}

type resolveBody struct {
	Action                 string `json:"action"`
	ExpectedVersion        int64  `json:"expected_version"`
	ExpectedEvidenceDigest string `json:"expected_evidence_digest"`
	TTLSec                 int    `json:"ttl_sec"`
	Note                   string `json:"note"`
	writeMeta
}

func (s *Server) handleResolveReview(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticate(w, r)
	if !ok || !s.requirePolicy(w) || !s.checkWriteOrigin(w, r) {
		return
	}
	var body resolveBody
	if !decodeBody(w, r, &body) {
		return
	}
	detail, err := s.store.GetReviewDetail(r.Context(), p.AllowedNetworks(), r.PathValue("id"))
	if err != nil {
		writePolicyError(w, err)
		return
	}
	req := policy.Request{
		Operation: policy.OpResolveReview,
		NetworkID: detail.Item.NetworkID,
		Review: &policy.ReviewResolutionSpec{
			ReviewID: detail.Item.ID, Action: body.Action, ExpectedVersion: body.ExpectedVersion,
			ExpectedEvidenceDigest: body.ExpectedEvidenceDigest, TTLSec: body.TTLSec, Note: body.Note,
		},
	}
	body.writeMeta.apply(r, &req)
	s.applyAndRespond(w, r, p, req, http.StatusOK)
}

type triageBody struct {
	Action                 string  `json:"action"` // "note" | "enrich"
	ExpectedEvidenceDigest string  `json:"expected_evidence_digest"`
	RecommendedAction      string  `json:"recommended_action"`
	RiskScore              int     `json:"risk_score"`
	Confidence             float64 `json:"confidence"`
	Reasoning              string  `json:"reasoning"`
}

func (s *Server) handleTriageReview(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticate(w, r)
	if !ok || !s.checkWriteOrigin(w, r) {
		return
	}
	if err := authz.RequireCap(p, authz.CapTriage); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	var body triageBody
	if !decodeBody(w, r, &body) {
		return
	}
	detail, err := s.store.GetReviewDetail(r.Context(), p.AllowedNetworks(), r.PathValue("id"))
	if err != nil {
		writePolicyError(w, err)
		return
	}
	switch body.Action {
	case "enrich":
		if s.enricher == nil {
			writeError(w, http.StatusServiceUnavailable, "enrichment is disabled")
			return
		}
		queued := s.enricher.Enqueue(detail.Item.TargetType, detail.Item.Target, true)
		writeJSON(w, http.StatusAccepted, map[string]any{"queued": queued, "target": detail.Item.Target,
			"note": "re-enrichment is rate limited per registrable domain or IP; non-public IPs are never enriched"})
	case "note":
		rec, err := BuildTriageNote(p, detail, body.ExpectedEvidenceDigest, body.RecommendedAction, body.RiskScore, body.Confidence, body.Reasoning, "human_triage")
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "code": "invalid"})
			return
		}
		inserted, err := s.store.InsertAssessmentBound(r.Context(), *rec)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !inserted {
			writeJSON(w, http.StatusConflict, map[string]any{"error": store.ErrStaleReview.Error(), "code": "stale_review"})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"recorded": true, "assessment_id": rec.ID, "note": "recommendation saved; live policy unchanged"})
	default:
		writeError(w, http.StatusBadRequest, "action must be note or enrich")
	}
}

// BuildTriageNote validates a recommendation-only assessment bound to the
// caller-supplied evidence digest.
func BuildTriageNote(p *authz.Principal, detail *store.ReviewDetail, expectedDigest, action string, risk int, confidence float64, reasoning, actorType string) (*store.AssessmentRecord, error) {
	if strings.TrimSpace(expectedDigest) == "" {
		return nil, errors.New("expected_evidence_digest is required")
	}
	if expectedDigest != detail.Item.EvidenceDigest {
		return nil, errors.New("stale evidence_digest; re-fetch review detail before submitting triage note")
	}
	switch action {
	case "approve", "approve_temp", "deny", "block", "escalate":
	default:
		return nil, errors.New("recommended_action must be approve, approve_temp, deny, block, or escalate")
	}
	if risk < 0 || risk > 100 || confidence < 0 || confidence > 1 {
		return nil, errors.New("risk_score must be 0..100 and confidence 0..1")
	}
	reasoning = strings.TrimSpace(reasoning)
	if len(reasoning) == 0 || len(reasoning) > 1000 {
		return nil, errors.New("reasoning must be 1..1000 chars")
	}
	return &store.AssessmentRecord{
		ID: store.NewID(), ReviewItemID: detail.Item.ID, ActorType: actorType, ActorID: p.TokenID + ":" + p.Name,
		EvidenceDigest: expectedDigest, RecommendedAction: action, RiskScore: risk, Confidence: confidence,
		Reasoning: reasoning, CreatedAt: time.Now().UTC(),
	}, nil
}

type hostModeBody struct {
	Mode          string `json:"mode"`
	Protected     *bool  `json:"protected"`
	AgentAutonomy string `json:"agent_autonomy"`
	// L7Inspect: absent = unchanged; "" = inherit gateway default; "none" | "tls_sni".
	L7Inspect *string `json:"l7_inspect"`
	writeMeta
}

func (s *Server) handleSetHostMode(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticate(w, r)
	if !ok || !s.requirePolicy(w) || !s.checkWriteOrigin(w, r) {
		return
	}
	var body hostModeBody
	if !decodeBody(w, r, &body) {
		return
	}
	req := policy.Request{
		Operation: policy.OpSetHostMode,
		NetworkID: r.PathValue("network_id"),
		Host:      &policy.HostPostureSpec{HostID: r.PathValue("host_id"), Mode: body.Mode, Protected: body.Protected, AgentAutonomy: body.AgentAutonomy, L7Inspect: body.L7Inspect},
	}
	body.writeMeta.apply(r, &req)
	s.applyAndRespond(w, r, p, req, http.StatusOK)
}

type hostMergeBody struct {
	TargetHostID string `json:"target_host_id"`
	writeMeta
}

// handleMergeHost folds the path host (an unknown-* / mac-* / k8s-* host) into
// target_host_id. Requires mode_admin scoped to network_id.
func (s *Server) handleMergeHost(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticate(w, r)
	if !ok || !s.requirePolicy(w) || !s.checkWriteOrigin(w, r) {
		return
	}
	var body hostMergeBody
	if !decodeBody(w, r, &body) {
		return
	}
	req := policy.Request{
		Operation: policy.OpMergeHost,
		NetworkID: r.PathValue("network_id"),
		Merge:     &policy.HostMergeSpec{SourceHostID: r.PathValue("host_id"), TargetHostID: body.TargetHostID},
	}
	body.writeMeta.apply(r, &req)
	s.applyAndRespond(w, r, p, req, http.StatusOK)
}

type hostProfileBody struct {
	DisplayName       *string    `json:"display_name,omitempty"`
	Role              string     `json:"role,omitempty"`
	Protected         *bool      `json:"protected,omitempty"`
	Notes             *string    `json:"notes,omitempty"`
	ExpectedUpdatedAt *time.Time `json:"expected_updated_at,omitempty"`
	writeMeta
}

// handleUpdateHost renames / re-roles / (un)protects / annotates any host.
func (s *Server) handleUpdateHost(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticate(w, r)
	if !ok || !s.requirePolicy(w) || !s.checkWriteOrigin(w, r) {
		return
	}
	var body hostProfileBody
	if !decodeBody(w, r, &body) {
		return
	}
	req := policy.Request{
		Operation: policy.OpUpdateHost,
		NetworkID: r.PathValue("network_id"),
		Profile: &policy.HostProfileSpec{HostID: r.PathValue("host_id"), DisplayName: body.DisplayName, Role: body.Role, Protected: body.Protected,
			Notes: body.Notes, ExpectedUpdatedAt: body.ExpectedUpdatedAt},
	}
	body.writeMeta.apply(r, &req)
	s.applyAndRespond(w, r, p, req, http.StatusOK)
}

type hostCreateBody struct {
	NetworkID string `json:"network_id"`
	policy.HostCreateSpec
	writeMeta
}

// handleCreateHost creates an operator-managed host (mode_admin).
func (s *Server) handleCreateHost(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticate(w, r)
	if !ok || !s.requirePolicy(w) || !s.checkWriteOrigin(w, r) {
		return
	}
	var body hostCreateBody
	if !decodeBody(w, r, &body) {
		return
	}
	spec := body.HostCreateSpec
	req := policy.Request{Operation: policy.OpCreateHost, NetworkID: body.NetworkID, Create: &spec}
	body.writeMeta.apply(r, &req)
	s.applyAndRespond(w, r, p, req, http.StatusCreated)
}

type hostBindingsBody struct {
	IPs               *[]string  `json:"ips,omitempty"`
	MACs              *[]string  `json:"macs,omitempty"`
	CIDRs             *[]string  `json:"cidrs,omitempty"`
	ExpectedUpdatedAt *time.Time `json:"expected_updated_at,omitempty"`
	writeMeta
}

// handleSetHostBindings replaces a host's operator-managed IPs / MACs / CIDRs
// (an omitted kind is left untouched; [] clears it). mode_admin.
func (s *Server) handleSetHostBindings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticate(w, r)
	if !ok || !s.requirePolicy(w) || !s.checkWriteOrigin(w, r) {
		return
	}
	var body hostBindingsBody
	if !decodeBody(w, r, &body) {
		return
	}
	req := policy.Request{
		Operation: policy.OpSetHostBindings,
		NetworkID: r.PathValue("network_id"),
		Bindings: &policy.HostBindingsSpec{HostID: r.PathValue("host_id"), IPs: body.IPs, MACs: body.MACs, CIDRs: body.CIDRs,
			ExpectedUpdatedAt: body.ExpectedUpdatedAt},
	}
	body.writeMeta.apply(r, &req)
	s.applyAndRespond(w, r, p, req, http.StatusOK)
}

type hostDeleteBody struct {
	ExpectedUpdatedAt    *time.Time `json:"expected_updated_at,omitempty"`
	ExpectedStateVersion *int64     `json:"expected_state_version,omitempty"`
	writeMeta
}

// handleDeleteHost permanently deletes a host and every row it owns
// (mode_admin). The body is optional (an empty first call returns the 428
// confirmation preview with exact impact counts); a non-empty body must be
// exactly one JSON object. Active host-scoped rules / suppressions /
// exemptions refuse the deletion with 409.
func (s *Server) handleDeleteHost(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticate(w, r)
	if !ok || !s.requirePolicy(w) || !s.checkWriteOrigin(w, r) {
		return
	}
	var body hostDeleteBody
	if !decodeBody(w, r, &body) {
		return
	}
	req := policy.Request{
		Operation: policy.OpDeleteHost,
		NetworkID: r.PathValue("network_id"),
		Delete: &policy.HostDeleteSpec{HostID: r.PathValue("host_id"), ExpectedUpdatedAt: body.ExpectedUpdatedAt,
			ExpectedStateVersion: body.ExpectedStateVersion},
	}
	body.writeMeta.apply(r, &req)
	s.applyAndRespond(w, r, p, req, http.StatusOK)
}
