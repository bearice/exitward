package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/eval"
	"github.com/bearice/exitward/internal/hostctx"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

// Operations accepted by the policy service.
const (
	OpUpsertRule    = "upsert_rule"
	OpGrantTemp     = "grant_temp"
	OpRevokeRule    = "revoke_rule"
	OpSetHostMode   = "set_host_mode"
	OpResolveReview = "resolve_review"
	OpMergeHost     = "merge_host"
	OpUpdateHost    = "update_host"
	// OpCreateHost creates an operator-managed host (optionally with static
	// IPs, MAC ownership and CIDR-mapped prefixes).
	OpCreateHost = "create_host"
	// OpSetHostBindings replaces a host's operator-managed IPs / MACs / CIDRs.
	OpSetHostBindings = "set_host_bindings"
	// OpDeleteHost permanently deletes a host and every row it owns. It is
	// destructive and irreversible, so it always requires two-step
	// confirmation and is refused while active host-scoped references exist.
	OpDeleteHost = "delete_host"
)

// Review resolution actions.
const (
	ResolveApprove     = "approve"
	ResolveApproveTemp = "approve_temp"
	ResolveDeny        = "deny"
	ResolveDismiss     = "dismiss"
)

const overflowTarget = "__cardinality_overflow__"

var (
	ErrInvalid              = errors.New("invalid policy request")
	ErrDenyShadow           = errors.New("temporary grant would shadow an active mandatory deny")
	ErrProtectedHost        = errors.New("temporary grants are forbidden on protected hosts")
	ErrProtectedMerge       = errors.New("protected hosts cannot be merged into another host")
	ErrHostChanged          = errors.New("host was modified since it was read; reload and retry")
	ErrRenewalCap           = errors.New("temporary grant exceeds the aggregate renewal window")
	ErrConfirmationRequired = errors.New("change affects protected hosts and requires two-step confirmation")
	ErrConfirmationInvalid  = errors.New("confirmation token is invalid, expired, or bound to a different principal/operation/state")
	// ErrHostInUse refuses delete_host while active host-scoped policy rules,
	// signal suppressions or flow exemptions still reference the host.
	ErrHostInUse = errors.New("host is still referenced by active host-scoped policy")
)

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// ConfirmationRequiredError carries a fresh preview (with a confirmation token)
// so clients can complete the two-step flow without a separate preview call.
type ConfirmationRequiredError struct{ Preview *PreviewResult }

func (e *ConfirmationRequiredError) Error() string {
	if e.Preview != nil && e.Preview.Operation == OpDeleteHost {
		return "delete_host is destructive and irreversible and requires two-step confirmation"
	}
	return ErrConfirmationRequired.Error()
}
func (e *ConfirmationRequiredError) Unwrap() error { return ErrConfirmationRequired }

// Request is a single policy mutation. Fields tagged json:"-" are transport
// metadata and excluded from the canonical request digest.
type Request struct {
	Operation    string                `json:"operation"`
	NetworkID    string                `json:"network_id"`
	Rule         *RuleSpec             `json:"rule,omitempty"`
	RuleID       string                `json:"rule_id,omitempty"`
	Host         *HostPostureSpec      `json:"host,omitempty"`
	Review       *ReviewResolutionSpec `json:"review,omitempty"`
	Merge        *HostMergeSpec        `json:"merge,omitempty"`
	Profile      *HostProfileSpec      `json:"profile,omitempty"`
	Create       *HostCreateSpec       `json:"create,omitempty"`
	Bindings     *HostBindingsSpec     `json:"bindings,omitempty"`
	Delete       *HostDeleteSpec       `json:"delete,omitempty"`
	Reason       string                `json:"reason,omitempty"`
	AssessmentID string                `json:"assessment_id,omitempty"`

	IdempotencyKey    string `json:"-"`
	RequestID         string `json:"-"`
	ConfirmationToken string `json:"-"`
}

type RuleSpec struct {
	ID        string `json:"id,omitempty"` // upsert_rule: replace this active rule
	ScopeType string `json:"scope_type"`
	ScopeID   string `json:"scope_id"`
	Action    string `json:"action"`
	MatchType string `json:"match_type"`
	Pattern   string `json:"pattern"`
	L4Proto   string `json:"l4_proto"`
	DstPort   int    `json:"dst_port"`
	TTLSec    int    `json:"ttl_sec,omitempty"`
}

type HostPostureSpec struct {
	HostID        string `json:"host_id"`
	Mode          string `json:"mode,omitempty"`
	Protected     *bool  `json:"protected,omitempty"`
	AgentAutonomy string `json:"agent_autonomy,omitempty"`
	// L7Inspect, when non-nil, sets the per-host optional TPROXY inspection
	// selector: "" (inherit the gateway proxy.default_inspect), "none" or
	// "tls_sni". nil leaves it unchanged.
	L7Inspect *string `json:"l7_inspect,omitempty"`
}

// HostMergeSpec folds an observed (unknown-* / mac-*) or Kubernetes workload
// (k8s-*) host into another host.
type HostMergeSpec struct {
	SourceHostID string `json:"source_host_id"`
	TargetHostID string `json:"target_host_id"`
}

// HostProfileSpec renames / re-roles / (un)protects / annotates any host
// (static-seeded or observed). Nil fields are left unchanged.
type HostProfileSpec struct {
	HostID      string  `json:"host_id"`
	DisplayName *string `json:"display_name,omitempty"`
	Role        string  `json:"role,omitempty"`
	Protected   *bool   `json:"protected,omitempty"`
	Notes       *string `json:"notes,omitempty"`
	// ExpectedUpdatedAt, when set, must equal the host's current updated_at.
	ExpectedUpdatedAt *time.Time `json:"expected_updated_at,omitempty"`
}

// HostCreateSpec creates an operator-managed host.
type HostCreateSpec struct {
	HostID        string           `json:"host_id"`
	DisplayName   string           `json:"display_name,omitempty"`
	Role          string           `json:"role,omitempty"`
	Mode          string           `json:"mode,omitempty"`
	Protected     bool             `json:"protected,omitempty"`
	AgentAutonomy string           `json:"agent_autonomy,omitempty"`
	L7Inspect     string           `json:"l7_inspect,omitempty"`
	IPs           []string         `json:"ips,omitempty"`
	MACs          []string         `json:"macs,omitempty"`
	CIDRs         []string         `json:"cidrs,omitempty"`
	Notes         string           `json:"notes,omitempty"`
	Context       *hostctx.Context `json:"context,omitempty"`
}

// HostBindingsSpec replaces a host's operator-managed bindings. A nil list
// leaves that kind untouched; an empty list clears it.
type HostBindingsSpec struct {
	HostID string    `json:"host_id"`
	IPs    *[]string `json:"ips,omitempty"`
	MACs   *[]string `json:"macs,omitempty"`
	CIDRs  *[]string `json:"cidrs,omitempty"`
	// ExpectedUpdatedAt, when set, must equal the host's current updated_at.
	ExpectedUpdatedAt *time.Time `json:"expected_updated_at,omitempty"`
}

// HostDeleteSpec permanently deletes a host (delete_host).
type HostDeleteSpec struct {
	HostID string `json:"host_id"`
	// ExpectedUpdatedAt, when set, must equal the host's current updated_at.
	ExpectedUpdatedAt *time.Time `json:"expected_updated_at,omitempty"`
	// ExpectedStateVersion, when set, must equal the network's current
	// state_version (else ErrStateConflict).
	ExpectedStateVersion *int64 `json:"expected_state_version,omitempty"`
}

type ReviewResolutionSpec struct {
	ReviewID               string `json:"review_id"`
	Action                 string `json:"action"`
	ExpectedVersion        int64  `json:"expected_version,omitempty"`
	ExpectedEvidenceDigest string `json:"expected_evidence_digest,omitempty"`
	TTLSec                 int    `json:"ttl_sec,omitempty"`
	Note                   string `json:"note,omitempty"`
}

// Digest is the canonical SHA-256 of the request (excluding transport metadata).
func (r Request) Digest() string {
	b, _ := json.Marshal(r)
	return store.SHA256Hex(b)
}

var (
	validRoles     = map[string]bool{"server": true, "workstation": true, "mobile": true, "infra": true, "iot": true, "container": true, "vpn_client": true, "unknown": true}
	validModes     = map[string]bool{"observe": true, "warn": true, "enforce_whitelist": true}
	validAutonomy  = map[string]bool{"none": true, "suggest_only": true, "auto_low_risk": true}
	validL7Inspect = map[string]bool{"": true, "none": true, "tls_sni": true}
	validActions   = map[string]bool{"allow": true, "deny": true, "override_allow": true, "log_only": true}
	validMatchType = map[string]bool{"exact_domain": true, "suffix_domain": true, "ip_cidr": true}
	validProtos    = map[string]bool{"any": true, "tcp": true, "udp": true, "icmp": true, "icmpv6": true}
)

// normalizeRuleSpec validates and canonicalizes a rule spec in place.
func normalizeRuleSpec(rs *RuleSpec) error {
	rs.ScopeType = strings.ToLower(strings.TrimSpace(rs.ScopeType))
	rs.ScopeID = strings.TrimSpace(rs.ScopeID)
	rs.Action = strings.ToLower(strings.TrimSpace(rs.Action))
	rs.MatchType = strings.ToLower(strings.TrimSpace(rs.MatchType))
	rs.L4Proto = config.NormalizeL4Proto(rs.L4Proto)
	if rs.L4Proto == "" {
		rs.L4Proto = "any"
	}
	switch rs.ScopeType {
	case "global":
		rs.ScopeID = ""
	case "role":
		if !validRoles[rs.ScopeID] {
			return invalidf("unknown role scope_id %q", rs.ScopeID)
		}
	case "host":
		if rs.ScopeID == "" {
			return invalidf("host scope requires scope_id")
		}
	default:
		return invalidf("scope_type must be global, role, or host")
	}
	if !validActions[rs.Action] {
		return invalidf("action must be allow, deny, override_allow, or log_only")
	}
	if !validMatchType[rs.MatchType] {
		return invalidf("match_type must be exact_domain, suffix_domain, or ip_cidr")
	}
	if !validProtos[rs.L4Proto] {
		return invalidf("l4_proto must be any, tcp, udp, icmp, or icmpv6")
	}
	if rs.DstPort < 0 || rs.DstPort > 65535 {
		return invalidf("dst_port out of range")
	}
	if rs.TTLSec < 0 {
		return invalidf("ttl_sec must be >= 0")
	}
	switch rs.MatchType {
	case "exact_domain", "suffix_domain":
		p := strings.TrimSpace(rs.Pattern)
		if rs.MatchType == "suffix_domain" {
			p = strings.TrimPrefix(strings.TrimPrefix(p, "*"), ".")
		}
		if strings.ContainsAny(p, "*?/ ") {
			return invalidf("domain pattern %q must not contain wildcards", rs.Pattern)
		}
		norm, err := domain.Normalize(p)
		if err != nil {
			return invalidf("invalid domain pattern %q: %v", rs.Pattern, err)
		}
		rs.Pattern = norm
	case "ip_cidr":
		p := strings.TrimSpace(rs.Pattern)
		if pfx, err := netip.ParsePrefix(p); err == nil {
			if pfx.Addr().Is4In6() {
				return invalidf("use a plain IPv4 prefix instead of IPv4-mapped %q", rs.Pattern)
			}
			rs.Pattern = pfx.Masked().String()
		} else if addr, ok := domain.CanonicalIP(p); ok {
			rs.Pattern = netip.PrefixFrom(addr, addr.BitLen()).String()
		} else {
			return invalidf("invalid ip_cidr pattern %q", rs.Pattern)
		}
	}
	return nil
}

// ---------------------------------------------------------------- effective model

func toEvalRule(r store.PolicyRuleRecord) eval.PolicyRule {
	return eval.PolicyRule{
		ID: r.ID, NetworkID: r.NetworkID, ScopeType: r.ScopeType, ScopeID: r.ScopeID, Action: r.Action,
		MatchType: r.MatchType, Pattern: r.Pattern, L4Proto: r.L4Proto, DstPort: r.DstPort,
		ExpiresAt: r.ExpiresAt, Enabled: r.Enabled && r.RevokedAt == nil && r.ExpiredAt == nil,
	}
}

// ToEvalRules converts store records into evaluator rules.
func ToEvalRules(rs []store.PolicyRuleRecord) []eval.PolicyRule {
	out := make([]eval.PolicyRule, 0, len(rs))
	for _, r := range rs {
		out = append(out, toEvalRule(r))
	}
	return out
}

// HostContext converts a host record into an evaluator host context.
func HostContext(h store.HostRecord) eval.HostContext {
	return eval.HostContext{ID: h.ID, NetworkID: h.NetworkID, Role: h.Role, Mode: h.Mode, Protected: h.Protected}
}

// buildContent produces the canonical, sorted effective-policy body.
func buildContent(hosts []store.HostRecord, rules []store.PolicyRuleRecord, now time.Time) protocol.PolicyContent {
	c := protocol.PolicyContent{Hosts: make([]protocol.PolicyHost, 0, len(hosts)), Rules: make([]protocol.PolicyRule, 0, len(rules))}
	for _, h := range hosts {
		c.Hosts = append(c.Hosts, protocol.PolicyHost{ID: h.ID, Role: h.Role, Mode: h.Mode, Protected: h.Protected, L7Inspect: h.L7Inspect})
	}
	for _, r := range rules {
		if !r.IsActiveAt(now) {
			continue
		}
		pr := protocol.PolicyRule{
			ID: r.ID, ScopeType: r.ScopeType, ScopeID: r.ScopeID, Action: r.Action, MatchType: r.MatchType,
			Pattern: r.Pattern, L4Proto: r.L4Proto, DstPort: r.DstPort, Kind: r.Kind,
		}
		if pr.Kind == "" {
			pr.Kind = "permanent"
		}
		if r.ExpiresAt != nil {
			pr.ExpiresAt = r.ExpiresAt.UTC().Format(time.RFC3339)
		}
		c.Rules = append(c.Rules, pr)
	}
	sort.Slice(c.Hosts, func(i, j int) bool { return c.Hosts[i].ID < c.Hosts[j].ID })
	sort.Slice(c.Rules, func(i, j int) bool { return c.Rules[i].ID < c.Rules[j].ID })
	return c
}

// hostFingerprint captures everything that determines a host's effective policy.
func hostFingerprint(h store.HostRecord, rules []store.PolicyRuleRecord, now time.Time) string {
	hc := HostContext(h)
	ids := make([]string, 0)
	for _, r := range rules {
		if !r.IsActiveAt(now) {
			continue
		}
		if eval.RuleScopeApplies(toEvalRule(r), hc) {
			ids = append(ids, r.ID)
		}
	}
	sort.Strings(ids)
	return fmt.Sprintf("%s|%s|%t|%s", h.Role, h.Mode, h.Protected, strings.Join(ids, ","))
}

// HostImpact describes how one host's effective policy changes.
type HostImpact struct {
	HostID          string `json:"host_id"`
	Protected       bool   `json:"protected"`
	ModeBefore      string `json:"mode_before,omitempty"`
	ModeAfter       string `json:"mode_after,omitempty"`
	ProbeTarget     string `json:"probe_target,omitempty"`
	VerdictBefore   string `json:"verdict_before,omitempty"`
	VerdictAfter    string `json:"verdict_after,omitempty"`
	IndirectEffects bool   `json:"indirect"` // true when caused by a role/global rule rather than a host-scoped change
}

type impactResult struct {
	affected       []HostImpact
	protectedHosts []string
}

func computeImpact(before, after state, probe *probeTarget, hostScoped string, now time.Time) impactResult {
	beforeByID := make(map[string]store.HostRecord, len(before.hosts))
	for _, h := range before.hosts {
		beforeByID[h.ID] = h
	}
	afterByID := make(map[string]store.HostRecord, len(after.hosts))
	ids := make([]string, 0, len(after.hosts))
	for _, h := range after.hosts {
		afterByID[h.ID] = h
		ids = append(ids, h.ID)
	}
	for _, h := range before.hosts {
		if _, ok := afterByID[h.ID]; !ok {
			ids = append(ids, h.ID)
		}
	}
	sort.Strings(ids)
	var res impactResult
	for _, id := range ids {
		bh, bok := beforeByID[id]
		ah, aok := afterByID[id]
		var bfp, afp string
		if bok {
			bfp = hostFingerprint(bh, before.rules, now)
		}
		if aok {
			afp = hostFingerprint(ah, after.rules, now)
		}
		if bfp == afp {
			continue
		}
		hi := HostImpact{HostID: id, Protected: bh.Protected || ah.Protected, ModeBefore: bh.Mode, ModeAfter: ah.Mode, IndirectEffects: id != hostScoped}
		if probe != nil {
			hi.ProbeTarget = probe.target
			if bok {
				hi.VerdictBefore = eval.Evaluate(probe.query(bh, now), ToEvalRules(before.rules)).Verdict
			}
			if aok {
				hi.VerdictAfter = eval.Evaluate(probe.query(ah, now), ToEvalRules(after.rules)).Verdict
			}
		}
		res.affected = append(res.affected, hi)
		if hi.Protected {
			res.protectedHosts = append(res.protectedHosts, id)
		}
	}
	return res
}

type probeTarget struct {
	targetType, target, proto string
	port                      int
}

func (p *probeTarget) query(h store.HostRecord, now time.Time) eval.Query {
	return eval.Query{Host: HostContext(h), TargetType: p.targetType, Target: p.target, L4Proto: p.proto, DstPort: p.port, Now: now}
}

func probeForRule(r store.PolicyRuleRecord) *probeTarget {
	p := &probeTarget{proto: r.L4Proto, port: r.DstPort}
	if p.proto == "any" {
		p.proto = "tcp"
	}
	if p.port == 0 {
		p.port = 443
	}
	switch r.MatchType {
	case "exact_domain", "suffix_domain":
		p.targetType, p.target = "domain", r.Pattern
	case "ip_cidr":
		pfx, err := netip.ParsePrefix(r.Pattern)
		if err != nil {
			return nil
		}
		p.targetType, p.target = "raw_ip", pfx.Addr().String()
	default:
		return nil
	}
	return p
}

// state is an in-memory snapshot of a network's effective-policy inputs.
type state struct {
	hosts []store.HostRecord
	rules []store.PolicyRuleRecord // active rules only
}

func (s state) clone() state {
	return state{hosts: append([]store.HostRecord(nil), s.hosts...), rules: append([]store.PolicyRuleRecord(nil), s.rules...)}
}

func (s state) host(id string) (store.HostRecord, bool) {
	for _, h := range s.hosts {
		if h.ID == id {
			return h, true
		}
	}
	return store.HostRecord{}, false
}

func (s state) withoutRule(id string) state {
	out := state{hosts: s.hosts, rules: make([]store.PolicyRuleRecord, 0, len(s.rules))}
	for _, r := range s.rules {
		if r.ID != id {
			out.rules = append(out.rules, r)
		}
	}
	return out
}

func (s state) withHost(h store.HostRecord) state {
	out := state{hosts: make([]store.HostRecord, 0, len(s.hosts)), rules: s.rules}
	for _, x := range s.hosts {
		if x.ID == h.ID {
			out.hosts = append(out.hosts, h)
		} else {
			out.hosts = append(out.hosts, x)
		}
	}
	return out
}
