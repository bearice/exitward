// Package dyntriage implements validation, defaults resolution and matching
// for the DB-backed operational triage state introduced by migration 0007:
// flow exemptions, per-network triage settings, and agent alert filters.
//
// Everything here is control-plane triage only: it shapes review/alert
// creation (and agent-side IDS alert filtering) but never creates, alters or
// bypasses egress policy_rules, network state_version, or signed revisions.
// Static YAML (triage.*, alert_control.filters) stays a read-only fallback.
package dyntriage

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
	"github.com/bearice/exitward/internal/store"
	"github.com/bearice/exitward/internal/suppression"
	"golang.org/x/net/publicsuffix"
)

// ErrInvalid wraps every validation failure.
var ErrInvalid = errors.New("invalid dynamic triage request")

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

var validProtos = map[string]bool{"any": true, "tcp": true, "udp": true, "icmp": true, "icmpv6": true}

// MaxTTLSec bounds exemption lifetime (0 = permanent).
const MaxTTLSec = 365 * 24 * 3600

const (
	maxPortsPerList   = 64
	maxRangesPerList  = 32
	maxLowRiskPorts   = 256
	maxCIDRsPerFilter = 64
)

// ---------------------------------------------------------------- flow exemptions

// ExemptionSpec is the caller-supplied shape of a flow exemption.
type ExemptionSpec struct {
	ScopeType     string   `json:"scope_type"`
	ScopeID       string   `json:"scope_id"`
	Proto         string   `json:"proto,omitempty"`
	SrcPorts      []int    `json:"src_ports,omitempty"`
	DstPorts      []int    `json:"dst_ports,omitempty"`
	SrcPortRanges []string `json:"src_port_ranges,omitempty"`
	DstPortRanges []string `json:"dst_port_ranges,omitempty"`
	// DstCIDRs optionally narrows the exemption to destination IPs inside at
	// least one prefix; empty = any destination IP. It never replaces the
	// port narrowing requirement.
	DstCIDRs []string `json:"dst_cidrs,omitempty"`
	// DstDomains optionally limits the exemption to raw-IP flows (no SNI,
	// HTTP Host or in-TTL DNS name of their own) whose destination address
	// the same host reached by one of these names over the same protocol
	// and port within VerifiedNameWindow. Entries are exact names or
	// "*.example.com" (subdomains only, see domain.MatchesSuffix). Such a
	// rule never matches on address alone, so it covers rotating addresses
	// without exempting the provider's whole range.
	DstDomains   []string `json:"dst_domains,omitempty"`
	SkipBaseline *bool    `json:"skip_baseline,omitempty"` // nil defaults to true (same as YAML exempt_flows)
	TTLSec       int      `json:"ttl_sec,omitempty"`
}

// ShouldSkipBaseline resolves the nil default.
func (sp ExemptionSpec) ShouldSkipBaseline() bool { return sp.SkipBaseline == nil || *sp.SkipBaseline }

// NormalizeExemption validates and canonicalizes sp in place, reusing the
// static triage.exempt_flows constraints (a port/proto narrowing is required).
func NormalizeExemption(sp *ExemptionSpec, networkID string) error {
	sp.ScopeType = strings.ToLower(strings.TrimSpace(sp.ScopeType))
	sp.ScopeID = strings.TrimSpace(sp.ScopeID)
	if err := normalizeScope(&sp.ScopeType, &sp.ScopeID, networkID); err != nil {
		return err
	}
	sp.Proto = config.NormalizeL4Proto(sp.Proto)
	if sp.Proto == "" {
		sp.Proto = "any"
	}
	if !validProtos[sp.Proto] {
		return invalidf("proto must be any, tcp, udp, icmp, or icmpv6")
	}
	var err error
	if sp.SrcPorts, err = normalizePorts("src_ports", sp.SrcPorts, 0); err != nil {
		return err
	}
	if sp.DstPorts, err = normalizePorts("dst_ports", sp.DstPorts, 0); err != nil {
		return err
	}
	if sp.SrcPortRanges, err = normalizeRanges("src_port_ranges", sp.SrcPortRanges); err != nil {
		return err
	}
	if sp.DstPortRanges, err = normalizeRanges("dst_port_ranges", sp.DstPortRanges); err != nil {
		return err
	}
	if sp.DstCIDRs, err = NormalizeDstCIDRs(sp.DstCIDRs); err != nil {
		return err
	}
	if sp.DstDomains, err = NormalizeDstDomains(sp.DstDomains); err != nil {
		return err
	}
	if len(sp.SrcPorts)+len(sp.DstPorts)+len(sp.SrcPortRanges)+len(sp.DstPortRanges) == 0 {
		// Same discipline as YAML exempt_flows, but stricter: a DB exemption
		// must narrow by port; a proto-only rule would blind a whole scope.
		return invalidf("exemption must specify src_ports, dst_ports, src_port_ranges, or dst_port_ranges")
	}
	if sp.TTLSec < 0 || sp.TTLSec > MaxTTLSec {
		return invalidf("ttl_sec must be 0 (permanent) .. %d", MaxTTLSec)
	}
	return nil
}

// NormalizeDstCIDRs validates and canonicalizes exemption destination
// prefixes (masked, deduplicated, deterministically sorted). Malformed,
// IPv4-mapped, zoned and /0 prefixes are rejected; nil/empty stays empty.
func NormalizeDstCIDRs(raws []string) ([]string, error) {
	if len(raws) > maxCIDRsPerFilter {
		return nil, invalidf("dst_cidrs: at most %d prefixes", maxCIDRsPerFilter)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raws))
	for _, raw := range raws {
		p, err := store.NormalizeCIDR(raw)
		if err != nil {
			return nil, invalidf("dst_cidrs: %v", err)
		}
		c := p.String()
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	store.SortCIDRs(out)
	return out, nil
}

// maxDomainsPerExemption bounds dst_domains.
const maxDomainsPerExemption = 16

// VerifiedNameWindow is how far back a dst_domains exemption looks for a
// flow from the same host to the same address, protocol and port that
// carried one of its names (SNI, HTTP Host, or an in-TTL DNS attribution).
const VerifiedNameWindow = 24 * time.Hour

// NormalizeDstDomains validates and canonicalizes exemption destination
// names: exact names or "*.name" (subdomains of name). A wildcard over a
// public suffix ("*.com", "*.co.uk") is rejected. Output is deduplicated
// and sorted; nil/empty stays empty.
func NormalizeDstDomains(raws []string) ([]string, error) {
	if len(raws) > maxDomainsPerExemption {
		return nil, invalidf("dst_domains: at most %d names", maxDomainsPerExemption)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raws))
	for _, raw := range raws {
		raw = strings.TrimSpace(raw)
		wild := strings.HasPrefix(raw, "*.")
		name, err := domain.Normalize(strings.TrimPrefix(raw, "*."))
		if err != nil {
			return nil, invalidf("dst_domains: invalid name %q", raw)
		}
		if wild {
			if ps, _ := publicsuffix.PublicSuffix(name); ps == name {
				return nil, invalidf("dst_domains: %q covers a whole public suffix", raw)
			}
			name = "*." + name
		}
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out, nil
}

func normalizeScope(scopeType, scopeID *string, networkID string) error {
	switch *scopeType {
	case suppression.ScopeHost:
		if *scopeID == "" {
			return invalidf("host scope requires scope_id")
		}
		if len(*scopeID) > 200 {
			return invalidf("scope_id too long")
		}
	case suppression.ScopeRole:
		*scopeID = strings.ToLower(*scopeID)
		if !suppression.ValidRole(*scopeID) {
			return invalidf("unknown role scope_id %q", *scopeID)
		}
	case suppression.ScopeNetwork:
		if *scopeID == "" {
			*scopeID = networkID
		}
		if *scopeID != networkID {
			return invalidf("network scope_id must equal network_id")
		}
	default:
		return invalidf("scope_type must be host, role, or network")
	}
	return nil
}

func normalizePorts(field string, ports []int, min int) ([]int, error) {
	if len(ports) > maxPortsPerList {
		return nil, invalidf("%s: at most %d ports", field, maxPortsPerList)
	}
	seen := map[int]bool{}
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if p < min || p > 65535 {
			return nil, invalidf("%s: invalid port %d", field, p)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out, nil
}

func normalizeRanges(field string, raws []string) ([]string, error) {
	if len(raws) > maxRangesPerList {
		return nil, invalidf("%s: at most %d ranges", field, maxRangesPerList)
	}
	out := make([]string, 0, len(raws))
	for _, raw := range raws {
		pr, err := config.ParsePortRange(raw)
		if err != nil {
			return nil, invalidf("%s: %v", field, err)
		}
		if pr.Lo == 0 && pr.Hi == 65535 {
			return nil, invalidf("%s: range %q covers every port", field, raw)
		}
		out = append(out, fmt.Sprintf("%d-%d", pr.Lo, pr.Hi))
	}
	return out, nil
}

// CompiledExemption is a match-ready exemption (static YAML or DB).
type CompiledExemption struct {
	ID           string // "" for static YAML rules
	NetworkID    string // "" = any network (YAML only)
	ScopeType    string // "" (YAML: optional host_id), host, role, network
	ScopeID      string
	Proto        string
	SrcPorts     []int
	DstPorts     []int
	SrcRanges    []config.PortRange
	DstRanges    []config.PortRange
	DstPrefixes  []netip.Prefix // empty = any destination IP
	DstDomains   []string       // non-empty: raw-IP flows with a verified name only (MatchesName)
	SkipBaseline bool
}

// CompileStatic converts YAML triage.exempt_flows (validated at load).
func CompileStatic(rules []config.FlowExemptRule) []CompiledExemption {
	out := make([]CompiledExemption, 0, len(rules))
	for _, r := range rules {
		ce := CompiledExemption{NetworkID: r.NetworkID, Proto: config.NormalizeL4Proto(r.Proto), SrcPorts: r.SrcPorts, DstPorts: r.DstPorts,
			SkipBaseline: r.ShouldSkipBaseline()}
		if r.HostID != "" {
			ce.ScopeType, ce.ScopeID = suppression.ScopeHost, r.HostID
		}
		ce.SrcRanges, _ = config.ParsePortRanges(r.SrcPortRanges)
		ce.DstRanges, _ = config.ParsePortRanges(r.DstPortRanges)
		out = append(out, ce)
	}
	return out
}

// CompileRecords converts active DB exemption rows.
func CompileRecords(recs []store.FlowExemptionRecord) []CompiledExemption {
	out := make([]CompiledExemption, 0, len(recs))
	for _, r := range recs {
		ce := CompiledExemption{ID: r.ID, NetworkID: r.NetworkID, ScopeType: r.ScopeType, ScopeID: r.ScopeID, Proto: config.NormalizeL4Proto(r.Proto),
			SrcPorts: r.SrcPorts, DstPorts: r.DstPorts, SkipBaseline: r.SkipBaseline}
		var err error
		if ce.DstDomains, err = NormalizeDstDomains(r.DstDomains); err != nil {
			continue // defensive: a malformed name list must not become match-any-name
		}
		if ce.SrcRanges, err = config.ParsePortRanges(r.SrcPortRanges); err != nil {
			continue // defensive: never widen a malformed row into a match-all
		}
		if ce.DstRanges, err = config.ParsePortRanges(r.DstPortRanges); err != nil {
			continue
		}
		if ce.DstPrefixes, err = parseStoredPrefixes(r.DstCIDRs); err != nil {
			continue // defensive: a malformed dst_cidrs row must not become match-any-IP
		}
		out = append(out, ce)
	}
	return out
}

func parseStoredPrefixes(raws []string) ([]netip.Prefix, error) {
	if len(raws) == 0 {
		return nil, nil
	}
	out := make([]netip.Prefix, 0, len(raws))
	for _, raw := range raws {
		p, err := store.NormalizeCIDR(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// Matches reports whether the flow (proto already normalized) is exempt.
// dstIP may be the zero Addr when the destination IP is unknown (e.g. an
// aggregate domain baseline); an exemption narrowed by DstPrefixes then
// never matches, so an unknown destination is never silently exempted.
// A name-scoped exemption (DstDomains) never matches here: the address
// alone does not prove the name (see NameCandidates / MatchesName).
func (ce CompiledExemption) Matches(networkID string, host *store.HostRecord, proto string, dstIP netip.Addr, srcPort, dstPort int) bool {
	if len(ce.DstDomains) > 0 {
		return false
	}
	return ce.matchesFlow(networkID, host, proto, dstIP, srcPort, dstPort)
}

// MatchesName reports whether name (already normalized) is one of the
// exemption's destination names.
func (ce CompiledExemption) MatchesName(name string) bool {
	for _, p := range ce.DstDomains {
		if domain.MatchesSuffix(name, p) {
			return true
		}
	}
	return false
}

// NameCandidates returns the name-scoped exemptions whose scope, protocol,
// ports and (optional) prefixes match the flow. The caller must still prove
// one of their names for the destination with MatchesName.
func NameCandidates(rules []CompiledExemption, networkID string, host *store.HostRecord, proto string, dstIP netip.Addr, srcPort, dstPort int) []*CompiledExemption {
	proto = config.NormalizeL4Proto(proto)
	var out []*CompiledExemption
	for i := range rules {
		if len(rules[i].DstDomains) > 0 && rules[i].matchesFlow(networkID, host, proto, dstIP, srcPort, dstPort) {
			out = append(out, &rules[i])
		}
	}
	return out
}

func (ce CompiledExemption) matchesFlow(networkID string, host *store.HostRecord, proto string, dstIP netip.Addr, srcPort, dstPort int) bool {
	if ce.NetworkID != "" && ce.NetworkID != networkID {
		return false
	}
	switch ce.ScopeType {
	case "":
	case suppression.ScopeHost:
		if host == nil || host.ID != ce.ScopeID {
			return false
		}
	case suppression.ScopeRole:
		if host == nil || host.Role != ce.ScopeID {
			return false
		}
	case suppression.ScopeNetwork:
		if ce.ScopeID != networkID {
			return false
		}
	default:
		return false
	}
	if ce.Proto != "" && ce.Proto != "any" && ce.Proto != proto {
		return false
	}
	if !portMatches(ce.SrcPorts, ce.SrcRanges, srcPort) || !portMatches(ce.DstPorts, ce.DstRanges, dstPort) {
		return false
	}
	return prefixMatches(ce.DstPrefixes, dstIP)
}

func prefixMatches(prefixes []netip.Prefix, addr netip.Addr) bool {
	if len(prefixes) == 0 {
		return true
	}
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap().WithZone("")
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func portMatches(list []int, ranges []config.PortRange, port int) bool {
	if len(list) == 0 && len(ranges) == 0 {
		return true
	}
	for _, p := range list {
		if p == port {
			return true
		}
	}
	for _, r := range ranges {
		if r.Contains(port) {
			return true
		}
	}
	return false
}

// FirstMatch returns the first matching exemption (static YAML first, then DB
// oldest first) and whether one matched.
func FirstMatch(rules []CompiledExemption, networkID string, host *store.HostRecord, proto string, dstIP netip.Addr, srcPort, dstPort int) (*CompiledExemption, bool) {
	proto = config.NormalizeL4Proto(proto)
	for i := range rules {
		if rules[i].Matches(networkID, host, proto, dstIP, srcPort, dstPort) {
			return &rules[i], true
		}
	}
	return nil, false
}

// ---------------------------------------------------------------- per-network triage settings

// PortRule is the JSON form of config.PortRule.
type PortRule struct {
	Proto   string `json:"proto"`
	DstPort int    `json:"dst_port"`
}

// BeaconOverrides overrides config.BeaconConfig fields; nil = YAML default.
type BeaconOverrides struct {
	Enabled        *bool    `json:"enabled,omitempty"`
	MinSamples     *int     `json:"min_samples,omitempty"`
	MinIntervalSec *int     `json:"min_interval_sec,omitempty"`
	MaxCV          *float64 `json:"max_cv,omitempty"`
	ScoreThreshold *float64 `json:"score_threshold,omitempty"`
	LongTunnelSec  *int     `json:"long_tunnel_sec,omitempty"`
}

// Overrides is the settings_json document. Every field is optional; a nil
// field falls back to the static YAML triage value.
type Overrides struct {
	RawIPLowRiskPorts        *[]PortRule      `json:"raw_ip_low_risk_ports,omitempty"`
	SuppressZeroReplyRawIP   *bool            `json:"suppress_zero_reply_raw_ip,omitempty"`
	SuppressQUICNoSNI        *bool            `json:"suppress_quic_no_sni,omitempty"`
	ReviewFirstSeenInObserve *bool            `json:"review_first_seen_in_observe,omitempty"`
	Beacon                   *BeaconOverrides `json:"beacon,omitempty"`
}

// Effective is the resolved triage settings for one network.
type Effective struct {
	RawIPLowRiskPorts        []PortRule      `json:"raw_ip_low_risk_ports"`
	SuppressZeroReplyRawIP   bool            `json:"suppress_zero_reply_raw_ip"`
	SuppressQUICNoSNI        bool            `json:"suppress_quic_no_sni"`
	ReviewFirstSeenInObserve bool            `json:"review_first_seen_in_observe"`
	Beacon                   EffectiveBeacon `json:"beacon"`
	beaconCfg                config.BeaconConfig
}

// EffectiveBeacon is the JSON view of the resolved beacon detector config.
type EffectiveBeacon struct {
	Enabled        bool    `json:"enabled"`
	MinSamples     int     `json:"min_samples"`
	MinIntervalSec int     `json:"min_interval_sec"`
	MaxCV          float64 `json:"max_cv"`
	ScoreThreshold float64 `json:"score_threshold"`
	LongTunnelSec  int     `json:"long_tunnel_sec"`
}

// BeaconConfig returns the resolved detector config (defaults applied).
func (e Effective) BeaconConfig() config.BeaconConfig { return e.beaconCfg }

// IsLowRiskRawIPPort reports whether proto/dstPort is a configured low-risk raw-IP port.
func (e Effective) IsLowRiskRawIPPort(proto string, dstPort int) bool {
	proto = config.NormalizeL4Proto(proto)
	for _, r := range e.RawIPLowRiskPorts {
		rp := config.NormalizeL4Proto(r.Proto)
		if rp != "" && rp != "any" && rp != proto {
			continue
		}
		if r.DstPort == dstPort {
			return true
		}
	}
	return false
}

// Defaults resolves the YAML triage block alone.
func Defaults(t config.TriageConfig) Effective { return Resolve(t, nil) }

// Resolve merges ov (may be nil) over the YAML defaults.
func Resolve(t config.TriageConfig, ov *Overrides) Effective {
	e := Effective{
		SuppressZeroReplyRawIP:   t.SuppressZeroReplyRawIP,
		SuppressQUICNoSNI:        t.SuppressQUICNoSNI,
		ReviewFirstSeenInObserve: t.ReviewFirstSeenInObserve,
		RawIPLowRiskPorts:        make([]PortRule, 0, len(t.RawIPLowRiskPorts)),
	}
	for _, r := range t.RawIPLowRiskPorts {
		e.RawIPLowRiskPorts = append(e.RawIPLowRiskPorts, PortRule{Proto: r.Proto, DstPort: r.DstPort})
	}
	bc := t.Beacon
	if ov != nil {
		if ov.RawIPLowRiskPorts != nil {
			e.RawIPLowRiskPorts = append([]PortRule{}, (*ov.RawIPLowRiskPorts)...)
		}
		if ov.SuppressZeroReplyRawIP != nil {
			e.SuppressZeroReplyRawIP = *ov.SuppressZeroReplyRawIP
		}
		if ov.SuppressQUICNoSNI != nil {
			e.SuppressQUICNoSNI = *ov.SuppressQUICNoSNI
		}
		if ov.ReviewFirstSeenInObserve != nil {
			e.ReviewFirstSeenInObserve = *ov.ReviewFirstSeenInObserve
		}
		if b := ov.Beacon; b != nil {
			if b.Enabled != nil {
				v := *b.Enabled
				bc.Enabled = &v
			}
			if b.MinSamples != nil {
				bc.MinSamples = *b.MinSamples
			}
			if b.MinIntervalSec != nil {
				bc.MinIntervalSec = *b.MinIntervalSec
			}
			if b.MaxCV != nil {
				bc.MaxCV = *b.MaxCV
			}
			if b.ScoreThreshold != nil {
				bc.ScoreThreshold = *b.ScoreThreshold
			}
			if b.LongTunnelSec != nil {
				bc.LongTunnelSec = *b.LongTunnelSec
			}
		}
	}
	bc = bc.WithDefaults()
	e.beaconCfg = bc
	e.Beacon = EffectiveBeacon{Enabled: bc.IsEnabled(), MinSamples: bc.MinSamples, MinIntervalSec: bc.MinIntervalSec,
		MaxCV: bc.MaxCV, ScoreThreshold: bc.ScoreThreshold, LongTunnelSec: bc.LongTunnelSec}
	return e
}

// ParseOverrides decodes a stored settings_json document (strict).
func ParseOverrides(raw string) (*Overrides, error) {
	var ov Overrides
	if strings.TrimSpace(raw) == "" {
		return &ov, nil
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ov); err != nil {
		return nil, invalidf("settings: %v", err)
	}
	return &ov, nil
}

// NormalizeOverrides validates ov in place (bounds mirror the YAML detector).
func NormalizeOverrides(ov *Overrides) error {
	if ov == nil {
		return invalidf("settings are required")
	}
	if ov.RawIPLowRiskPorts != nil {
		list := *ov.RawIPLowRiskPorts
		if len(list) > maxLowRiskPorts {
			return invalidf("raw_ip_low_risk_ports: at most %d entries", maxLowRiskPorts)
		}
		out := make([]PortRule, 0, len(list))
		seen := map[PortRule]bool{}
		for i, r := range list {
			r.Proto = config.NormalizeL4Proto(r.Proto)
			if r.Proto == "" {
				r.Proto = "any"
			}
			if !validProtos[r.Proto] {
				return invalidf("raw_ip_low_risk_ports[%d]: proto must be any, tcp, udp, icmp, or icmpv6", i)
			}
			if r.DstPort < 0 || r.DstPort > 65535 {
				return invalidf("raw_ip_low_risk_ports[%d]: invalid dst_port %d", i, r.DstPort)
			}
			if !seen[r] {
				seen[r] = true
				out = append(out, r)
			}
		}
		ov.RawIPLowRiskPorts = &out
	}
	if b := ov.Beacon; b != nil {
		if b.MinSamples != nil && (*b.MinSamples < 2 || *b.MinSamples > 10000) {
			return invalidf("beacon.min_samples must be 2..10000")
		}
		if b.MinIntervalSec != nil && (*b.MinIntervalSec < 1 || *b.MinIntervalSec > 86400) {
			return invalidf("beacon.min_interval_sec must be 1..86400")
		}
		if b.MaxCV != nil && (*b.MaxCV <= 0 || *b.MaxCV > 10) {
			return invalidf("beacon.max_cv must be in (0, 10]")
		}
		if b.ScoreThreshold != nil && (*b.ScoreThreshold <= 0 || *b.ScoreThreshold > 1) {
			return invalidf("beacon.score_threshold must be in (0, 1]")
		}
		if b.LongTunnelSec != nil && (*b.LongTunnelSec < 60 || *b.LongTunnelSec > 30*86400) {
			return invalidf("beacon.long_tunnel_sec must be 60..2592000")
		}
		if *b == (BeaconOverrides{}) {
			ov.Beacon = nil
		}
	}
	return nil
}

// ---------------------------------------------------------------- agent alert filters

// AlertFilterSpec is the caller-supplied shape of an agent alert filter.
type AlertFilterSpec struct {
	Name           string   `json:"name,omitempty"`
	Action         string   `json:"action"`
	SID            int64    `json:"sid,omitempty"`
	SignatureExact string   `json:"signature_exact,omitempty"`
	DomainExact    string   `json:"domain_exact,omitempty"`
	DomainSuffix   string   `json:"domain_suffix,omitempty"`
	SrcCIDRs       []string `json:"src_cidrs,omitempty"`
	DstPorts       []int    `json:"dst_ports,omitempty"`
	L4Proto        string   `json:"l4_proto,omitempty"`
	WindowSec      int      `json:"window_sec,omitempty"`
}

// NormalizeAlertFilter validates sp in place, reusing the static
// config.AlertFilterRule constraints (config.AlertControlConfig.Validate).
func NormalizeAlertFilter(sp *AlertFilterSpec, reason string) error {
	sp.Name = strings.TrimSpace(sp.Name)
	sp.Action = strings.ToLower(strings.TrimSpace(sp.Action))
	sp.SignatureExact = strings.TrimSpace(sp.SignatureExact)
	sp.DomainExact = strings.TrimSpace(sp.DomainExact)
	sp.DomainSuffix = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(sp.DomainSuffix), "*"), ".")
	sp.L4Proto = config.NormalizeL4Proto(sp.L4Proto)
	if sp.L4Proto == "any" {
		sp.L4Proto = ""
	}
	if len(sp.Name) > 128 {
		return invalidf("name too long")
	}
	if len(sp.SignatureExact) > 512 {
		return invalidf("signature_exact too long")
	}
	if len(sp.SrcCIDRs) > maxCIDRsPerFilter {
		return invalidf("src_cidrs: at most %d prefixes", maxCIDRsPerFilter)
	}
	for _, d := range []*string{&sp.DomainExact, &sp.DomainSuffix} {
		if *d == "" {
			continue
		}
		if strings.ContainsAny(*d, "*?/ ") {
			return invalidf("domain %q must be a plain domain without wildcards", *d)
		}
		if _, isIP := domain.CanonicalIP(*d); isIP {
			return invalidf("domain %q is an IP address", *d)
		}
		n, err := domain.Normalize(*d)
		if err != nil {
			return invalidf("invalid domain %q: %v", *d, err)
		}
		*d = n
	}
	if sp.DomainSuffix != "" && !strings.Contains(sp.DomainSuffix, ".") {
		return invalidf("domain_suffix %q must have at least two DNS labels", sp.DomainSuffix)
	}
	cidrs := make([]string, 0, len(sp.SrcCIDRs))
	for _, c := range sp.SrcCIDRs {
		p, err := domain.CanonicalPrefix(c)
		if err != nil {
			return invalidf("invalid src_cidr %q: %v", c, err)
		}
		cidrs = append(cidrs, p.String())
	}
	sp.SrcCIDRs = cidrs
	var err error
	if sp.DstPorts, err = normalizePorts("dst_ports", sp.DstPorts, 1); err != nil {
		return err
	}
	if sp.WindowSec > 86400 {
		return invalidf("window_sec must be <= 86400")
	}
	rule := sp.ConfigRule(reason)
	if err := (config.AlertControlConfig{Filters: []config.AlertFilterRule{rule}}).Validate(); err != nil {
		return invalidf("%s", strings.TrimPrefix(err.Error(), "alert_control.filters[0]: "))
	}
	return nil
}

// ConfigRule converts the spec to the agent-side rule shape.
func (sp AlertFilterSpec) ConfigRule(reason string) config.AlertFilterRule {
	return config.AlertFilterRule{Name: sp.Name, Reason: reason, Action: sp.Action, SID: sp.SID, SignatureExact: sp.SignatureExact,
		DomainExact: sp.DomainExact, DomainSuffix: sp.DomainSuffix, SrcCIDRs: sp.SrcCIDRs, DstPorts: sp.DstPorts,
		L4Proto: sp.L4Proto, WindowSec: sp.WindowSec}
}

// IsBroadAlertFilter reports filters that silence alerts network-wide: no
// src_cidrs, or any src_cidr wider than a /24 (IPv4) or /64 (IPv6). Broad
// filters require two-step confirmation. Widths are measured after
// domain.CanonicalPrefix, so an IPv4-mapped prefix is judged as the IPv4
// scope the agent actually matches (also for legacy stored records on
// revoke); unparsable or ambiguous prefixes count as broad.
func IsBroadAlertFilter(srcCIDRs []string) bool {
	if len(srcCIDRs) == 0 {
		return true
	}
	for _, c := range srcCIDRs {
		p, err := domain.CanonicalPrefix(c)
		if err != nil {
			return true
		}
		if (p.Addr().Is4() && p.Bits() < 24) || (!p.Addr().Is4() && p.Bits() < 64) {
			return true
		}
	}
	return false
}

// RecordRule converts a stored filter to the agent-side rule shape.
func RecordRule(r store.AgentAlertFilterRecord) config.AlertFilterRule {
	return config.AlertFilterRule{Name: r.Name, Reason: r.Reason, Action: r.Action, SID: r.SID, SignatureExact: r.SignatureExact,
		DomainExact: r.DomainExact, DomainSuffix: r.DomainSuffix, SrcCIDRs: r.SrcCIDRs, DstPorts: r.DstPorts,
		L4Proto: r.L4Proto, WindowSec: r.WindowSec}
}
