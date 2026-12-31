package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/hostctx"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/store"
)

// toolError maps service errors onto JSON-RPC errors. Protected-host
// confirmation returns code -32010 with the preview (incl. token) as data.
func toolError(err error) *rpcError {
	var cre *policy.ConfirmationRequiredError
	var bootstrapConfirm *policy.BootstrapConfirmationRequiredError
	var typeErr *json.UnmarshalTypeError
	var syntaxErr *json.SyntaxError
	switch {
	case errors.As(err, &typeErr), errors.As(err, &syntaxErr):
		// Argument decoding failures are JSON-RPC Invalid Params.
		return &rpcError{Code: -32602, Message: "invalid params: " + err.Error()}
	case errors.As(err, &cre):
		return &rpcError{Code: -32010, Message: confirmationMessage(err, cre.Preview), Data: cre.Preview}
	case errors.As(err, &bootstrapConfirm):
		v := bootstrapConfirm.Result
		return &rpcError{Code: -32010, Message: fmt.Sprintf("confirmation required: confirmation_token=%s expires_at=%s operation_digest=%s", v.ConfirmationToken, v.ConfirmationExpiresAt.UTC().Format(time.RFC3339), v.OperationDigest), Data: v}
	case errors.Is(err, authz.ErrForbidden), errors.Is(err, authz.ErrUnauthenticated), errors.Is(err, policy.ErrProtectedHost), errors.Is(err, policy.ErrProtectedMerge):
		return &rpcError{Code: -32003, Message: err.Error()}
	case errors.Is(err, store.ErrIdempotencyConflict), errors.Is(err, store.ErrStaleReview), errors.Is(err, store.ErrStateConflict),
		errors.Is(err, policy.ErrConfirmationInvalid), errors.Is(err, store.ErrNonceReused), errors.Is(err, policy.ErrDenyShadow),
		errors.Is(err, policy.ErrHostChanged), errors.Is(err, policy.ErrSelectionChanged), errors.Is(err, policy.ErrCandidateDrift),
		errors.Is(err, store.ErrBindingConflict), errors.Is(err, store.ErrHostExists), errors.Is(err, policy.ErrHostInUse):
		return &rpcError{Code: -32009, Message: err.Error()}
	case errors.Is(err, policy.ErrInvalid), errors.Is(err, policy.ErrRenewalCap), errors.Is(err, errInvalidArgs), errors.Is(err, hostctx.ErrInvalid),
		errors.Is(err, store.ErrInvalidReviewQuery):
		return &rpcError{Code: -32602, Message: err.Error()}
	}
	return &rpcError{Code: -32000, Message: err.Error()}
}

// confirmationMessage renders a -32010 message that carries the token
// itself: many MCP clients show only error.message and hide error.data, so
// the agent must be able to complete the two-step flow from the text alone.
// error.data still carries the full preview for structured clients.
func confirmationMessage(err error, pv *policy.PreviewResult) string {
	if pv == nil || pv.ConfirmationToken == "" {
		return err.Error() + "; call preview_policy_diff to obtain a confirmation_token"
	}
	var b strings.Builder
	b.WriteString("confirmation required")
	if pv.Operation == policy.OpDeleteHost {
		b.WriteString(" for destructive, irreversible delete_host")
	}
	if len(pv.ProtectedHosts) > 0 {
		b.WriteString(" for protected host(s) " + strings.Join(pv.ProtectedHosts, ","))
	}
	b.WriteString(": confirmation_token=" + pv.ConfirmationToken)
	if pv.ConfirmationExpires != nil {
		b.WriteString(" expires_at=" + pv.ConfirmationExpires.UTC().Format(time.RFC3339))
	}
	b.WriteString(" operation_digest=" + pv.OperationDigest)
	if pv.SelectionDigest != "" {
		b.WriteString(" selection_digest=" + pv.SelectionDigest)
	}
	if pv.MovedRules > 0 {
		fmt.Fprintf(&b, " moved_rules=%d", pv.MovedRules)
	}
	if im := pv.DeleteImpact; im != nil {
		fmt.Fprintf(&b, " delete_impact=open_bindings:%d,total_bindings:%d,mac_aliases:%d,cidr_bindings:%d,baselines:%d,open_reviews:%d,total_reviews:%d,flows:%d,dns_observations:%d,external_signals:%d,merge_tombstones:%d",
			im.OpenBindings, im.TotalBindings, im.MACAliases, im.CIDRBindings, im.Baselines, im.OpenReviews, im.TotalReviews,
			im.Flows, im.DNSObservations, im.ExternalSignals, im.MergeTombstones)
	}
	if pv.Summary != "" {
		b.WriteString(" summary=" + strconv.Quote(pv.Summary))
	}
	b.WriteString("; re-call the same tool with identical arguments plus confirmation_token (single use, bound to this principal, operation and state)")
	return b.String()
}

// writeArgs are transport fields accepted by every write tool.
type writeArgs struct {
	Reason            string `json:"reason"`
	IdempotencyKey    string `json:"idempotency_key"`
	ConfirmationToken string `json:"confirmation_token"`
	AssessmentID      string `json:"assessment_id"`
}

func (w writeArgs) apply(req *policy.Request) {
	req.Reason, req.IdempotencyKey, req.ConfirmationToken, req.AssessmentID = w.Reason, w.IdempotencyKey, w.ConfirmationToken, w.AssessmentID
	req.RequestID = "mcp-" + store.NewID()
}

var writeProps = map[string]any{
	"reason":             map[string]any{"type": "string", "maxLength": 1000},
	"idempotency_key":    map[string]any{"type": "string", "maxLength": 200},
	"confirmation_token": map[string]any{"type": "string", "description": "Token from preview_policy_diff when protected hosts are affected."},
	"assessment_id":      map[string]any{"type": "string"},
}

func withWriteProps(props map[string]any) map[string]any {
	for k, v := range writeProps {
		props[k] = v
	}
	return props
}

func ruleProps() map[string]any {
	return map[string]any{
		"scope_type": map[string]any{"type": "string", "enum": []string{"global", "role", "host"}},
		"scope_id":   map[string]any{"type": "string"},
		"action":     map[string]any{"type": "string", "enum": []string{"allow", "deny", "override_allow", "log_only"}},
		"match_type": map[string]any{"type": "string", "enum": []string{"exact_domain", "suffix_domain", "ip_cidr"}},
		"pattern":    map[string]any{"type": "string"},
		"l4_proto":   map[string]any{"type": "string", "enum": []string{"any", "tcp", "udp", "icmp", "icmpv6"}},
		"dst_port":   map[string]any{"type": "integer", "minimum": 0, "maximum": 65535},
		"ttl_sec":    map[string]any{"type": "integer", "minimum": 0},
	}
}

func hasAny(p *authz.Principal, caps ...authz.Capability) bool {
	for _, c := range caps {
		if p.HasCapability(c) {
			return true
		}
	}
	return false
}

// phase2Tools returns only the Phase 2 tools the principal may call; tools
// requiring capabilities the token lacks are hidden from tools/list.
func (s *Server) phase2Tools(p *authz.Principal) []map[string]any {
	var tools []map[string]any
	if s.policy != nil && p.HasCapability(authz.CapRead) {
		tools = append(tools, toolDef("preview_policy_diff",
			"Pure dry-run: compute before/after effective-policy impact of a mutation (incl. indirect role/global/mode effects on protected hosts, moved_rules for merge_host). "+
				"When requires_confirmation is true the result itself carries confirmation_token, confirmation_expires_at and operation_digest: then call the matching tool with the SAME arguments (incl. reason) plus confirmation_token. "+
				"Host operations: merge_host uses merge{source_host_id,target_host_id}; update_host uses profile{host_id,display_name,role,protected,notes,expected_updated_at}; "+
				"create_host uses create{host_id,display_name,role,mode,protected,agent_autonomy,l7_inspect,ips,macs,cidrs,notes,context}; set_host_bindings uses bindings{host_id,ips,macs,cidrs,expected_updated_at}; "+
				"delete_host uses delete{host_id,expected_updated_at,expected_state_version} and always requires confirmation (delete_impact lists the exact rows removed). "+
				"Desired policy only; enforcement activates in Phase 3.",
			map[string]any{
				"operation": map[string]any{"type": "string", "enum": []string{policy.OpUpsertRule, policy.OpGrantTemp, policy.OpRevokeRule, policy.OpSetHostMode, policy.OpResolveReview,
					policy.OpMergeHost, policy.OpUpdateHost, policy.OpCreateHost, policy.OpSetHostBindings, policy.OpDeleteHost}},
				"network_id": map[string]any{"type": "string"},
				"rule":       map[string]any{"type": "object", "properties": ruleProps()},
				"rule_id":    map[string]any{"type": "string"},
				"host":       map[string]any{"type": "object"},
				"review":     map[string]any{"type": "object"},
				"merge":      map[string]any{"type": "object", "properties": map[string]any{"source_host_id": map[string]any{"type": "string"}, "target_host_id": map[string]any{"type": "string"}}},
				"profile":    map[string]any{"type": "object", "properties": profileProps()},
				"create":     map[string]any{"type": "object", "properties": createHostProps()},
				"bindings":   map[string]any{"type": "object", "properties": bindingsProps()},
				"delete":     map[string]any{"type": "object", "properties": deleteHostProps()},
				"reason":     map[string]any{"type": "string", "maxLength": 1000, "description": "Must equal the reason later passed to the write tool (part of the operation digest)."},
			}, []string{"operation", "network_id"}))
	}
	if s.enricher != nil && p.HasCapability(authz.CapTriage) {
		tools = append(tools, toolDef("trigger_enrichment", "Queue a rate-limited RDAP / ASN / threat-intel re-enrichment for a review item's domain or public raw-IP target (never changes policy).",
			map[string]any{"review_item_id": map[string]any{"type": "string"}}, []string{"review_item_id"}))
	}
	if s.policy == nil {
		return tools
	}
	if hasAny(p, authz.CapGrantTemp, authz.CapPolicyAdmin) {
		tools = append(tools, toolDef("grant_temporary_allow",
			"Grant a host-scoped exact-domain temporary allow with explicit l4_proto and dst_port (ttl <= max_temp_ttl). Forbidden on protected hosts; rejected if any mandatory/role/global deny matches.",
			withWriteProps(map[string]any{
				"network_id": map[string]any{"type": "string"},
				"host_id":    map[string]any{"type": "string"},
				"domain":     map[string]any{"type": "string"},
				"l4_proto":   map[string]any{"type": "string", "enum": []string{"tcp", "udp"}},
				"dst_port":   map[string]any{"type": "integer", "minimum": 1, "maximum": 65535},
				"ttl_sec":    map[string]any{"type": "integer", "minimum": 1},
			}), []string{"network_id", "host_id", "domain", "l4_proto", "dst_port", "ttl_sec"}))
		tools = append(tools, toolDef("resolve_review_item",
			"Resolve a review with CAS on expected_evidence_digest/expected_version. approve and deny require policy_admin; approve_temp requires grant_temp; dismiss requires grant_temp or policy_admin.",
			withWriteProps(map[string]any{
				"review_item_id":           map[string]any{"type": "string"},
				"action":                   map[string]any{"type": "string", "enum": []string{policy.ResolveApprove, policy.ResolveApproveTemp, policy.ResolveDeny, policy.ResolveDismiss}},
				"expected_evidence_digest": map[string]any{"type": "string"},
				"expected_version":         map[string]any{"type": "integer"},
				"ttl_sec":                  map[string]any{"type": "integer"},
				"note":                     map[string]any{"type": "string", "maxLength": 1000},
			}), []string{"review_item_id", "action", "expected_evidence_digest"}))
	}
	if p.HasCapability(authz.CapPolicyAdmin) {
		props := ruleProps()
		props["network_id"] = map[string]any{"type": "string"}
		props["id"] = map[string]any{"type": "string", "description": "Replace this existing active rule"}
		tools = append(tools, toolDef("upsert_policy_rule", "Create or replace a permanent policy rule (override_allow additionally requires override_deny).",
			withWriteProps(props), []string{"network_id", "scope_type", "action", "match_type", "pattern"}))
		tools = append(tools, toolDef("revoke_policy_rule", "Revoke an active policy rule.",
			withWriteProps(map[string]any{"network_id": map[string]any{"type": "string"}, "rule_id": map[string]any{"type": "string"}}),
			[]string{"network_id", "rule_id"}))
	}
	if p.HasCapability(authz.CapModeAdmin) {
		tools = append(tools, toolDef("set_host_mode", "Change a host's mode, protected flag, agent_autonomy, or l7_inspect (protected hosts require two-step confirmation). l7_inspect: \"\" inherits the gateway proxy.default_inspect, \"none\" = DNS-resolved allow sets only (never TPROXY), \"tls_sni\" = DNS allow sets plus TPROXY TLS-SNI inspection.",
			withWriteProps(map[string]any{
				"network_id":     map[string]any{"type": "string"},
				"host_id":        map[string]any{"type": "string"},
				"mode":           map[string]any{"type": "string", "enum": []string{"observe", "warn", "enforce_whitelist"}},
				"protected":      map[string]any{"type": "boolean"},
				"agent_autonomy": map[string]any{"type": "string", "enum": []string{"none", "suggest_only", "auto_low_risk"}},
				"l7_inspect":     l7InspectProp(),
			}), []string{"network_id", "host_id"}))
		tools = append(tools, toolDef("merge_host", "Merge an auto-created unknown-*, mac-* or Kubernetes workload k8s-* host (bindings, baselines, reviews, flows, DNS, signals, host-scoped rules) into another host in the same network, then delete it. Audited; protected source hosts are refused.",
			withWriteProps(map[string]any{
				"network_id":     map[string]any{"type": "string"},
				"source_host_id": map[string]any{"type": "string", "description": "unknown-*, mac-* or k8s-* host to fold away"},
				"target_host_id": map[string]any{"type": "string"},
			}), []string{"network_id", "source_host_id", "target_host_id"}))
		updateProps := profileProps()
		updateProps["network_id"] = map[string]any{"type": "string"}
		tools = append(tools, toolDef("update_host", "Rename / re-role / (un)protect / annotate ANY host (static_hosts-seeded or observed). Sets name_source=operator so YAML restarts and DHCP never overwrite it. Editing a protected host, or protecting one, requires two-step confirmation (-32010 carries confirmation_token in the message).",
			withWriteProps(updateProps), []string{"network_id", "host_id"}))
		createProps := createHostProps()
		createProps["network_id"] = map[string]any{"type": "string"}
		tools = append(tools, toolDef("create_host", "Create an operator-managed host with optional static ips, MAC ownership (macs) and CIDR-mapped prefixes (cidrs, e.g. a pod network: every address inside is attributed to this host, longest prefix wins). Rejects duplicate ids, reserved unknown-*/mac-* ids, Kubernetes-adapter workload ids (k8s-<slug>-<12 hex>), and IPs/MACs/CIDRs owned by (or CIDRs overlapping those of) another host. Creating a protected host requires two-step confirmation.",
			withWriteProps(createProps), []string{"network_id", "host_id"}))
		bindProps := bindingsProps()
		bindProps["network_id"] = map[string]any{"type": "string"}
		delProps := deleteHostProps()
		delProps["network_id"] = map[string]any{"type": "string"}
		tools = append(tools, toolDef("delete_host", "Permanently delete a host and every row it owns (address bindings, MAC aliases, CIDR bindings, baselines, reviews + assessments, flows, DNS observations, external signals, merge tombstones). Irreversible: ALWAYS requires two-step confirmation (-32010 carries confirmation_token, expires_at, operation_digest and delete_impact in the message; or call preview_policy_diff with operation=delete_host). Refused with -32009 while active host-scoped policy rules, signal suppressions or flow exemptions exist (revoke them first). A host still declared in server.yaml static_hosts is re-seeded on the next server start.",
			withWriteProps(delProps), []string{"network_id", "host_id"}))
		tools = append(tools, toolDef("set_host_bindings", "Replace a host's operator-managed static ips, macs and/or cidrs. Omit a list to leave it untouched; pass [] to clear it. Takes effect on the next ingest batch (no restart). Never changes egress policy; protected hosts require two-step confirmation.",
			withWriteProps(bindProps), []string{"network_id", "host_id"}))
	}
	return tools
}

var hostRoles = []string{"server", "workstation", "mobile", "infra", "iot", "container", "vpn_client", "unknown"}

func strListDesc(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
}

func profileProps() map[string]any {
	props := map[string]any{
		"host_id":      map[string]any{"type": "string"},
		"display_name": map[string]any{"type": "string"},
		"role":         map[string]any{"type": "string", "enum": hostRoles},
		"protected":    map[string]any{"type": "boolean"},
		"notes":        map[string]any{"type": "string"},
		"expected_updated_at": map[string]any{"type": "string", "format": "date-time",
			"description": "optimistic precondition: the host's updated_at as last read; a mismatch fails with a conflict"},
	}
	return props
}

// l7InspectProp is the shared JSON schema of the per-host l7_inspect selector.
func l7InspectProp() map[string]any {
	return map[string]any{"type": "string", "enum": []string{"", "none", "tls_sni"},
		"description": "optional per-host TPROXY L7 inspection: \"\" = inherit gateway default, none = DNS-only, tls_sni = TPROXY TLS-SNI"}
}

func createHostProps() map[string]any {
	return map[string]any{
		"host_id":        map[string]any{"type": "string", "pattern": "^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$"},
		"display_name":   map[string]any{"type": "string"},
		"role":           map[string]any{"type": "string", "enum": hostRoles},
		"mode":           map[string]any{"type": "string", "enum": []string{"observe", "warn", "enforce_whitelist"}},
		"protected":      map[string]any{"type": "boolean"},
		"agent_autonomy": map[string]any{"type": "string", "enum": []string{"none", "suggest_only", "auto_low_risk"}},
		"l7_inspect":     l7InspectProp(),
		"ips":            strListDesc("static IPv4/IPv6 addresses"),
		"macs":           strListDesc("48-bit unicast MACs owned by this host"),
		"cidrs":          strListDesc("CIDR-mapped prefixes (canonicalized to the masked network)"),
		"notes":          map[string]any{"type": "string"},
		"context":        map[string]any{"type": "object", "description": "structured advisory context (same shape as update_host_context)"},
	}
}

func bindingsProps() map[string]any {
	props := map[string]any{
		"host_id": map[string]any{"type": "string"},
		"ips":     strListDesc("replace operator-managed static IPs (omit = unchanged, [] = clear)"),
		"macs":    strListDesc("replace operator-managed MAC ownership (omit = unchanged, [] = clear)"),
		"cidrs":   strListDesc("replace CIDR-mapped prefixes (omit = unchanged, [] = clear)"),
		"expected_updated_at": map[string]any{"type": "string", "format": "date-time",
			"description": "optimistic precondition: the host's updated_at as last read"},
	}
	return props
}

func deleteHostProps() map[string]any {
	return map[string]any{
		"host_id": map[string]any{"type": "string"},
		"expected_updated_at": map[string]any{"type": "string", "format": "date-time",
			"description": "optimistic precondition: the host's updated_at as last read"},
		"expected_state_version": map[string]any{"type": "integer", "minimum": 0,
			"description": "optimistic precondition: the network state_version as last read"},
	}
}

func strictUnmarshal(raw json.RawMessage, dst any) error {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: %v", policy.ErrInvalid, err)
	}
	return nil
}

func requireAnyCap(p *authz.Principal, caps ...authz.Capability) error {
	if hasAny(p, caps...) {
		return nil
	}
	names := make([]string, 0, len(caps))
	for _, c := range caps {
		names = append(names, string(c))
	}
	return fmt.Errorf("%w: requires capability %s", authz.ErrForbidden, strings.Join(names, " or "))
}

// executePhase2Tool dispatches Phase 2 tools. Capability checks run before any
// argument parsing or store access so unauthorized calls are always rejected.
func (s *Server) executePhase2Tool(ctx context.Context, p *authz.Principal, name string, raw json.RawMessage) (any, bool, error) {
	switch name {
	case "preview_policy_diff", "grant_temporary_allow", "resolve_review_item", "upsert_policy_rule", "revoke_policy_rule", "set_host_mode", "merge_host", "update_host",
		"create_host", "set_host_bindings", "delete_host":
		if s.policy == nil {
			return nil, true, fmt.Errorf("unknown or disabled tool %q", name)
		}
	case "trigger_enrichment":
	default:
		return nil, false, nil
	}

	switch name {
	case "preview_policy_diff":
		if err := authz.RequireCap(p, authz.CapRead); err != nil {
			return nil, true, err
		}
		var req policy.Request
		if err := strictUnmarshal(raw, &req); err != nil {
			return nil, true, err
		}
		pv, err := s.policy.Preview(ctx, p, req)
		return pv, true, err

	case "trigger_enrichment":
		if err := authz.RequireCap(p, authz.CapTriage); err != nil {
			return nil, true, err
		}
		if s.enricher == nil {
			return nil, true, errors.New("enrichment is disabled")
		}
		var a struct {
			ReviewItemID string `json:"review_item_id"`
		}
		if err := strictUnmarshal(raw, &a); err != nil {
			return nil, true, err
		}
		detail, err := s.store.GetReviewDetail(ctx, p.AllowedNetworks(), a.ReviewItemID)
		if err != nil {
			return nil, true, err
		}
		queued := s.enricher.Enqueue(detail.Item.TargetType, detail.Item.Target, true)
		return map[string]any{"queued": queued, "target": detail.Item.Target, "note": "rate limited per registrable domain or IP; enrichment never changes policy"}, true, nil

	case "grant_temporary_allow":
		if err := requireAnyCap(p, authz.CapGrantTemp, authz.CapPolicyAdmin); err != nil {
			return nil, true, err
		}
		var a struct {
			NetworkID string `json:"network_id"`
			HostID    string `json:"host_id"`
			Domain    string `json:"domain"`
			L4Proto   string `json:"l4_proto"`
			DstPort   int    `json:"dst_port"`
			TTLSec    int    `json:"ttl_sec"`
			writeArgs
		}
		if err := strictUnmarshal(raw, &a); err != nil {
			return nil, true, err
		}
		req := policy.Request{Operation: policy.OpGrantTemp, NetworkID: a.NetworkID, Rule: &policy.RuleSpec{
			ScopeType: "host", ScopeID: a.HostID, Action: "allow", MatchType: "exact_domain", Pattern: a.Domain,
			L4Proto: a.L4Proto, DstPort: a.DstPort, TTLSec: a.TTLSec,
		}}
		a.writeArgs.apply(&req)
		res, err := s.policy.Apply(ctx, p, req)
		return res, true, err

	case "resolve_review_item":
		if err := requireAnyCap(p, authz.CapGrantTemp, authz.CapPolicyAdmin); err != nil {
			return nil, true, err
		}
		var a struct {
			ReviewItemID           string `json:"review_item_id"`
			Action                 string `json:"action"`
			ExpectedEvidenceDigest string `json:"expected_evidence_digest"`
			ExpectedVersion        int64  `json:"expected_version"`
			TTLSec                 int    `json:"ttl_sec"`
			Note                   string `json:"note"`
			writeArgs
		}
		if err := strictUnmarshal(raw, &a); err != nil {
			return nil, true, err
		}
		detail, err := s.store.GetReviewDetail(ctx, p.AllowedNetworks(), a.ReviewItemID)
		if err != nil {
			return nil, true, err
		}
		req := policy.Request{Operation: policy.OpResolveReview, NetworkID: detail.Item.NetworkID, Review: &policy.ReviewResolutionSpec{
			ReviewID: detail.Item.ID, Action: a.Action, ExpectedVersion: a.ExpectedVersion,
			ExpectedEvidenceDigest: a.ExpectedEvidenceDigest, TTLSec: a.TTLSec, Note: a.Note,
		}}
		a.writeArgs.apply(&req)
		res, err := s.policy.Apply(ctx, p, req)
		return res, true, err

	case "upsert_policy_rule":
		if err := authz.RequireCap(p, authz.CapPolicyAdmin); err != nil {
			return nil, true, err
		}
		var a struct {
			NetworkID string `json:"network_id"`
			policy.RuleSpec
			writeArgs
		}
		if err := strictUnmarshal(raw, &a); err != nil {
			return nil, true, err
		}
		rs := a.RuleSpec
		req := policy.Request{Operation: policy.OpUpsertRule, NetworkID: a.NetworkID, Rule: &rs}
		a.writeArgs.apply(&req)
		res, err := s.policy.Apply(ctx, p, req)
		return res, true, err

	case "revoke_policy_rule":
		if err := authz.RequireCap(p, authz.CapPolicyAdmin); err != nil {
			return nil, true, err
		}
		var a struct {
			NetworkID string `json:"network_id"`
			RuleID    string `json:"rule_id"`
			writeArgs
		}
		if err := strictUnmarshal(raw, &a); err != nil {
			return nil, true, err
		}
		req := policy.Request{Operation: policy.OpRevokeRule, NetworkID: a.NetworkID, RuleID: a.RuleID}
		a.writeArgs.apply(&req)
		res, err := s.policy.Apply(ctx, p, req)
		return res, true, err

	case "set_host_mode":
		if err := authz.RequireCap(p, authz.CapModeAdmin); err != nil {
			return nil, true, err
		}
		var a struct {
			NetworkID     string  `json:"network_id"`
			HostID        string  `json:"host_id"`
			Mode          string  `json:"mode"`
			Protected     *bool   `json:"protected"`
			AgentAutonomy string  `json:"agent_autonomy"`
			L7Inspect     *string `json:"l7_inspect"`
			writeArgs
		}
		if err := strictUnmarshal(raw, &a); err != nil {
			return nil, true, err
		}
		req := policy.Request{Operation: policy.OpSetHostMode, NetworkID: a.NetworkID, Host: &policy.HostPostureSpec{
			HostID: a.HostID, Mode: a.Mode, Protected: a.Protected, AgentAutonomy: a.AgentAutonomy, L7Inspect: a.L7Inspect,
		}}
		a.writeArgs.apply(&req)
		res, err := s.policy.Apply(ctx, p, req)
		return res, true, err

	case "merge_host":
		if err := authz.RequireCap(p, authz.CapModeAdmin); err != nil {
			return nil, true, err
		}
		var a struct {
			NetworkID    string `json:"network_id"`
			SourceHostID string `json:"source_host_id"`
			TargetHostID string `json:"target_host_id"`
			writeArgs
		}
		if err := strictUnmarshal(raw, &a); err != nil {
			return nil, true, err
		}
		req := policy.Request{Operation: policy.OpMergeHost, NetworkID: a.NetworkID, Merge: &policy.HostMergeSpec{
			SourceHostID: a.SourceHostID, TargetHostID: a.TargetHostID,
		}}
		a.writeArgs.apply(&req)
		res, err := s.policy.Apply(ctx, p, req)
		return res, true, err

	case "update_host":
		if err := authz.RequireCap(p, authz.CapModeAdmin); err != nil {
			return nil, true, err
		}
		var a struct {
			NetworkID   string  `json:"network_id"`
			HostID      string  `json:"host_id"`
			DisplayName *string `json:"display_name"`
			Role        string  `json:"role"`
			Protected   *bool   `json:"protected"`
			Notes       *string `json:"notes"`
			// ExpectedUpdatedAt is an optional optimistic precondition.
			ExpectedUpdatedAt *time.Time `json:"expected_updated_at"`
			writeArgs
		}
		if err := strictUnmarshal(raw, &a); err != nil {
			return nil, true, err
		}
		req := policy.Request{Operation: policy.OpUpdateHost, NetworkID: a.NetworkID, Profile: &policy.HostProfileSpec{
			HostID: a.HostID, DisplayName: a.DisplayName, Role: a.Role, Protected: a.Protected, Notes: a.Notes, ExpectedUpdatedAt: a.ExpectedUpdatedAt,
		}}
		a.writeArgs.apply(&req)
		res, err := s.policy.Apply(ctx, p, req)
		return res, true, err

	case "create_host":
		if err := authz.RequireCap(p, authz.CapModeAdmin); err != nil {
			return nil, true, err
		}
		var a struct {
			NetworkID string `json:"network_id"`
			policy.HostCreateSpec
			writeArgs
		}
		if err := strictUnmarshal(raw, &a); err != nil {
			return nil, true, err
		}
		spec := a.HostCreateSpec
		req := policy.Request{Operation: policy.OpCreateHost, NetworkID: a.NetworkID, Create: &spec}
		a.writeArgs.apply(&req)
		res, err := s.policy.Apply(ctx, p, req)
		return res, true, err

	case "set_host_bindings":
		if err := authz.RequireCap(p, authz.CapModeAdmin); err != nil {
			return nil, true, err
		}
		var a struct {
			NetworkID         string     `json:"network_id"`
			HostID            string     `json:"host_id"`
			IPs               *[]string  `json:"ips"`
			MACs              *[]string  `json:"macs"`
			CIDRs             *[]string  `json:"cidrs"`
			ExpectedUpdatedAt *time.Time `json:"expected_updated_at"`
			writeArgs
		}
		if err := strictUnmarshal(raw, &a); err != nil {
			return nil, true, err
		}
		req := policy.Request{Operation: policy.OpSetHostBindings, NetworkID: a.NetworkID, Bindings: &policy.HostBindingsSpec{
			HostID: a.HostID, IPs: a.IPs, MACs: a.MACs, CIDRs: a.CIDRs, ExpectedUpdatedAt: a.ExpectedUpdatedAt,
		}}
		a.writeArgs.apply(&req)
		res, err := s.policy.Apply(ctx, p, req)
		return res, true, err

	case "delete_host":
		if err := authz.RequireCap(p, authz.CapModeAdmin); err != nil {
			return nil, true, err
		}
		var a struct {
			NetworkID            string     `json:"network_id"`
			HostID               string     `json:"host_id"`
			ExpectedUpdatedAt    *time.Time `json:"expected_updated_at"`
			ExpectedStateVersion *int64     `json:"expected_state_version"`
			writeArgs
		}
		if err := decodeStrictArgs(raw, &a); err != nil {
			return nil, true, err
		}
		req := policy.Request{Operation: policy.OpDeleteHost, NetworkID: a.NetworkID, Delete: &policy.HostDeleteSpec{
			HostID: a.HostID, ExpectedUpdatedAt: a.ExpectedUpdatedAt, ExpectedStateVersion: a.ExpectedStateVersion,
		}}
		a.writeArgs.apply(&req)
		res, err := s.policy.Apply(ctx, p, req)
		return res, true, err
	}
	return nil, false, nil
}
