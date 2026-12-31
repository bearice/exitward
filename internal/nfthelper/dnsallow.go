package nfthelper

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/protocol"
)

// Phase 4 Layer 1: DNS-resolved dynamic FQDN allow sets.
//
// The agent relays observed DNS answers (client_ip, qname, A/AAAA answers) to
// POST /v1/dns-allow. Nothing in that request is trusted: the helper
// re-evaluates every answer against its own active verified signed bundle
// (client bound to an enforce_whitelist host, an active allow /
// override_allow domain rule in scope for that host, no shadowing mandatory
// domain deny, a public non-local non-denied destination of the client's
// family) and only then adds (client, answer[, proto[, port]]) tuples with a
// kernel timeout to the dns_allow_* sets. Elements are tracked in memory so
// that a policy commit (which recreates `table inet exitward`) re-injects
// still-valid entries that still match the new bundle in the same nft
// transaction, while revoked or expired ones are dropped.

type dnsTriple struct {
	client netip.Addr
	qname  string
	ip     netip.Addr
}

type dnsElem struct {
	set, tuple string
}

// domRule is a pre-parsed domain rule of the active bundle.
type domRule struct {
	scopeType, scopeID, matchType, pattern, proto, expiresAt string
	port                                                     int
	override                                                 bool
}

// dnsAllowState is guarded by Server.mu.
type dnsAllowState struct {
	model   *model // nil = no active verified bundle (bootstrap / blocked)
	allows  []domRule
	denies  []domRule
	triples map[dnsTriple]time.Time // DNS-derived expiry, before rule capping
	live    map[dnsElem]time.Time   // effective kernel expiry per element
}

func newDNSAllowState() dnsAllowState {
	return dnsAllowState{triples: map[dnsTriple]time.Time{}, live: map[dnsElem]time.Time{}}
}

// reservedV4 are IPv4 ranges never admitted as a DNS-derived destination in
// addition to domain.IsPublicIP's private / loopback / link-local /
// multicast / unspecified / CGNAT exclusions.
var reservedV4 = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("240.0.0.0/4")}

var globalUnicastV6 = netip.MustParsePrefix("2000::/3")

// dnsActivate builds the evaluation view of a verified bundle. It is called
// for every bundle that becomes the applied policy.
func dnsActivate(rc RenderConfig, b *protocol.AgentPolicyBundle, now time.Time) (*model, []domRule, []domRule, error) {
	m, err := buildModel(rc, b, now)
	if err != nil {
		return nil, nil, nil, err
	}
	var allows, denies []domRule
	for _, r := range b.Content.Rules {
		if r.MatchType != "exact_domain" && r.MatchType != "suffix_domain" {
			continue
		}
		if r.Action != "allow" && r.Action != "override_allow" {
			continue
		}
		allows = append(allows, domRule{scopeType: r.ScopeType, scopeID: r.ScopeID, matchType: r.MatchType, pattern: r.Pattern,
			proto: r.L4Proto, port: r.DstPort, expiresAt: r.ExpiresAt, override: r.Action == "override_allow"})
	}
	for _, d := range b.Content.MandatoryDenies {
		if d.MatchType != "exact_domain" && d.MatchType != "suffix_domain" {
			continue
		}
		denies = append(denies, domRule{scopeType: d.ScopeType, scopeID: d.ScopeID, matchType: d.MatchType, pattern: d.Pattern,
			proto: d.L4Proto, port: d.DstPort, expiresAt: d.ExpiresAt})
	}
	return m, allows, denies, nil
}

func (r domRule) scopeApplies(h *hostInfo) bool {
	switch r.scopeType {
	case "global":
		return true
	case "role":
		return r.scopeID == h.role
	case "host":
		return r.scopeID == h.id
	}
	return false
}

func (r domRule) matches(qname string) bool {
	switch r.matchType {
	case "exact_domain":
		pat, err := domain.Normalize(r.pattern)
		if err != nil {
			return false
		}
		return qname == pat
	case "suffix_domain":
		return domain.MatchesSuffix(qname, r.pattern)
	}
	return false
}

// clientHost returns the enforce_whitelist host strictly bound to addr
// (longest binding prefix wins; an equally specific binding of another host
// is ambiguous and refused). It never falls back to another host.
func clientHost(m *model, addr netip.Addr) *hostInfo {
	var best *hostInfo
	bestBits, ambiguous := -1, false
	for _, h := range m.hosts {
		for _, p := range h.prefixes {
			if !p.Contains(addr) {
				continue
			}
			switch {
			case p.Bits() > bestBits:
				best, bestBits, ambiguous = h, p.Bits(), false
			case p.Bits() == bestBits && best != h:
				ambiguous = true
			}
		}
	}
	if best == nil || ambiguous || best.mode != "enforce_whitelist" {
		return nil
	}
	return best
}

// answerIPAllowed applies the destination guards to a DNS answer.
func (s *Server) answerIPAllowed(ip, client netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" || ip.Is4In6() || ip.Is4() != client.Is4() {
		return false
	}
	if !domain.IsPublicIP(ip) {
		return false
	}
	if ip.Is4() {
		if domain.InAnyPrefix(ip, reservedV4) {
			return false
		}
	} else if !globalUnicastV6.Contains(ip) {
		return false
	}
	if domain.InAnyPrefix(ip, s.rc.LocalCIDRs) {
		return false
	}
	for _, g := range s.rc.GatewayIPs {
		if g == ip {
			return false
		}
	}
	if s.dns.model != nil && domain.InAnyPrefix(ip, s.dns.model.denyDst[famIdx(famOf(netip.PrefixFrom(ip, ip.BitLen())))]) {
		return false
	}
	return true
}

type dnsGrant struct {
	elem dnsElem
	exp  time.Time
}

// evalTriple returns the set elements (with effective expiry) that the active
// bundle grants for one DNS answer, or nil.
func (s *Server) evalTriple(t dnsTriple, dnsExp, now time.Time) []dnsGrant {
	st := &s.dns
	if st.model == nil || !dnsExp.After(now) {
		return nil
	}
	h := clientHost(st.model, t.client)
	if h == nil || !s.answerIPAllowed(t.ip, t.client) {
		return nil
	}
	// Mandatory domain denies outrank discretionary allows; only an explicit
	// override_allow beats them (eval precedence). A deny of any proto/port
	// shadows every plain allow of the name: the restrictive choice.
	denied := false
	for _, d := range st.denies {
		if active, _, err := ruleTimeout(d.expiresAt, now); err != nil || !active {
			continue
		}
		if d.scopeApplies(h) && d.matches(t.qname) {
			denied = true
			break
		}
	}
	f := famOf(netip.PrefixFrom(t.ip, t.ip.BitLen()))
	head := t.client.String() + " . " + t.ip.String()
	best := map[dnsElem]time.Time{}
	for _, r := range st.allows {
		if denied && !r.override {
			continue
		}
		if !r.scopeApplies(h) || !r.matches(t.qname) {
			continue
		}
		active, secs, err := ruleTimeout(r.expiresAt, now)
		if err != nil || !active {
			continue
		}
		exp := dnsExp
		if secs > 0 {
			if rexp := now.Add(time.Duration(secs) * time.Second); rexp.Before(exp) {
				exp = rexp
			}
		}
		if !exp.After(now) {
			continue
		}
		spec, ok, err := parseL4(r.proto, r.port, f)
		if err != nil || !ok {
			continue
		}
		var elems []dnsElem
		switch {
		case spec.protos == nil:
			elems = append(elems, dnsElem{DNSAllowKind + "_" + f.sfx, head})
		case spec.port == 0:
			for _, p := range spec.protos {
				elems = append(elems, dnsElem{DNSAllowKind + "_proto_" + f.sfx, head + " . " + strconv.Itoa(int(p))})
			}
		default:
			for _, p := range spec.protos {
				elems = append(elems, dnsElem{DNSAllowKind + "_l4_" + f.sfx, head + " . " + strconv.Itoa(int(p)) + " . " + strconv.Itoa(spec.port)})
			}
		}
		for _, e := range elems {
			if cur, ok := best[e]; !ok || exp.After(cur) {
				best[e] = exp
			}
		}
	}
	out := make([]dnsGrant, 0, len(best))
	for e, exp := range best {
		out = append(out, dnsGrant{e, exp})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].elem.set != out[j].elem.set {
			return out[i].elem.set < out[j].elem.set
		}
		return out[i].elem.tuple < out[j].elem.tuple
	})
	return out
}

func timeoutSecs(exp, now time.Time) int64 {
	d := exp.Sub(now)
	secs := int64(d / time.Second)
	if d%time.Second != 0 {
		secs++
	}
	if secs < 1 {
		secs = 1
	}
	return secs
}

func elemStmt(verb string, e dnsElem, timeout int64) string {
	s := verb + " element " + TableFamily + " " + TableName + " " + e.set + " { " + e.tuple
	if timeout > 0 {
		s += " timeout " + strconv.FormatInt(timeout, 10) + "s"
	}
	return s + " }\n"
}

func (st *dnsAllowState) prune(now time.Time) {
	for e, exp := range st.live {
		if !exp.After(now) {
			delete(st.live, e)
		}
	}
	for t, exp := range st.triples {
		if !exp.After(now) {
			delete(st.triples, t)
		}
	}
}

func setCounts(live map[dnsElem]time.Time) map[string]int {
	n := map[string]int{}
	for e := range live {
		n[e.set]++
	}
	return n
}

func (s *Server) maxTriples() int { return 6 * s.rc.DNSAllow.MaxElements }

// planReinjectLocked re-evaluates every remembered DNS answer against the
// (new) active model and returns the element additions for a freshly
// recreated table, plus the resulting live / triple state.
func (s *Server) planReinjectLocked(now time.Time) (string, map[dnsElem]time.Time, map[dnsTriple]time.Time) {
	live, triples := map[dnsElem]time.Time{}, map[dnsTriple]time.Time{}
	if !s.rc.DNSAllow.Enabled || s.dns.model == nil {
		return "", live, triples
	}
	keys := make([]dnsTriple, 0, len(s.dns.triples))
	for t, exp := range s.dns.triples {
		if exp.After(now) {
			keys = append(keys, t)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.client != b.client {
			return a.client.Less(b.client)
		}
		if a.qname != b.qname {
			return a.qname < b.qname
		}
		return a.ip.Less(b.ip)
	})
	counts := map[string]int{}
	for _, t := range keys {
		dnsExp := s.dns.triples[t]
		kept := false
		for _, g := range s.evalTriple(t, dnsExp, now) {
			cur, ok := live[g.elem]
			if !ok && counts[g.elem.set] >= s.rc.DNSAllow.MaxElements {
				continue
			}
			if !ok {
				counts[g.elem.set]++
			}
			if !ok || g.exp.After(cur) {
				live[g.elem] = g.exp
			}
			kept = true
		}
		if kept {
			triples[t] = dnsExp
		}
	}
	elems := make([]dnsElem, 0, len(live))
	for e := range live {
		elems = append(elems, e)
	}
	sort.Slice(elems, func(i, j int) bool {
		if elems[i].set != elems[j].set {
			return elems[i].set < elems[j].set
		}
		return elems[i].tuple < elems[j].tuple
	})
	var sb strings.Builder
	for _, e := range elems {
		sb.WriteString(elemStmt("add", e, timeoutSecs(live[e], now)))
	}
	return sb.String(), live, triples
}

// activateLocked installs b as the active verified bundle for dns_allow
// evaluation and returns the re-injection script for the new table (empty
// when dns_allow is disabled or nothing survives).
func (s *Server) activateLocked(b *protocol.AgentPolicyBundle, now time.Time) (string, map[dnsElem]time.Time, map[dnsTriple]time.Time) {
	m, allows, denies, err := dnsActivate(s.rc, b, now)
	if err != nil {
		// Unreachable in practice: Render already accepted this bundle.
		s.dns = newDNSAllowState()
		return "", s.dns.live, s.dns.triples
	}
	s.dns.model, s.dns.allows, s.dns.denies = m, allows, denies
	return s.planReinjectLocked(now)
}

// deactivateDNSLocked drops every dynamic entry (bootstrap / expiry).
func (s *Server) deactivateDNSLocked() { s.dns = newDNSAllowState() }

// applyActiveLocked loads a policy ruleset together with the dns_allow
// re-injection for b in one nft transaction. Should the combined script be
// refused, the policy alone is applied and the dynamic entries are dropped
// (they refill from the next DNS answers): the policy never depends on them.
func (s *Server) applyActiveLocked(ctx context.Context, rs *Ruleset, b *protocol.AgentPolicyBundle, now time.Time) error {
	prev := s.dns
	reinj, live, triples := s.activateLocked(b, now)
	if reinj != "" && !s.cfg.DryRun {
		script := append(append([]byte(nil), rs.Script...), reinj...)
		if err := s.runner.Apply(ctx, script); err == nil {
			s.dns.live, s.dns.triples = live, triples
			return nil
		} else {
			s.logger.Warn("dns_allow re-injection refused; applying policy without dynamic entries", "err", err)
		}
		live, triples = map[dnsElem]time.Time{}, map[dnsTriple]time.Time{}
	}
	if err := s.applyLocked(ctx, rs); err != nil {
		s.dns = prev
		return err
	}
	s.dns.live, s.dns.triples = live, triples
	return nil
}

func clampTTL(ttl int64, rc RenderDNSAllow) int64 {
	if ttl < 0 {
		ttl = 0
	}
	ttl += int64(rc.GraceSec)
	if ttl < int64(rc.MinTTLSec) {
		ttl = int64(rc.MinTTLSec)
	}
	if ttl > int64(rc.MaxTTLSec) {
		ttl = int64(rc.MaxTTLSec)
	}
	return ttl
}

// DNSAllow evaluates DNS observations and adds the granted tuples to the
// dynamic allow sets.
func (s *Server) DNSAllow(ctx context.Context, req protocol.NFTHelperDNSAllowRequest) (*protocol.NFTHelperDNSAllowResponse, error) {
	if len(req.Observations) > protocol.NFTHelperDNSAllowMaxObservations {
		return nil, reject(http.StatusRequestEntityTooLarge, fmt.Errorf("at most %d observations per request", protocol.NFTHelperDNSAllowMaxObservations))
	}
	for _, o := range req.Observations {
		if len(o.Answers) > protocol.NFTHelperDNSAllowMaxAnswers {
			return nil, reject(http.StatusRequestEntityTooLarge, fmt.Errorf("at most %d answers per observation", protocol.NFTHelperDNSAllowMaxAnswers))
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if !s.rc.DNSAllow.Enabled {
		return &protocol.NFTHelperDNSAllowResponse{Disabled: "dns_allow disabled"}, nil
	}
	if s.blocked || s.applied.mode != ModeActive || s.dns.model == nil || !s.applied.validUntil.After(now) {
		return &protocol.NFTHelperDNSAllowResponse{Disabled: "no active verified signed policy"}, nil
	}
	st := &s.dns
	st.prune(now)
	resp := &protocol.NFTHelperDNSAllowResponse{}
	pendTriples := map[dnsTriple]time.Time{}
	pend := map[dnsElem]time.Time{}
	for _, o := range req.Observations {
		client, cerr := parseAddrStrict(o.ClientIP)
		qname, qerr := domain.Normalize(o.QName)
		if cerr != nil || qerr != nil {
			resp.Rejected += len(o.Answers)
			continue
		}
		for _, a := range o.Answers {
			ip, err := parseAddrStrict(a.IP)
			if err != nil {
				resp.Rejected++
				continue
			}
			t := dnsTriple{client: client, qname: qname, ip: ip}
			dnsExp := now.Add(time.Duration(clampTTL(a.TTLSec, s.rc.DNSAllow)) * time.Second)
			grants := s.evalTriple(t, dnsExp, now)
			if len(grants) == 0 {
				resp.Rejected++
				continue
			}
			if cur, ok := pendTriples[t]; !ok || dnsExp.After(cur) {
				pendTriples[t] = dnsExp
			}
			for _, g := range grants {
				if cur, ok := pend[g.elem]; !ok || g.exp.After(cur) {
					pend[g.elem] = g.exp
				}
			}
		}
	}
	elems := make([]dnsElem, 0, len(pend))
	for e := range pend {
		elems = append(elems, e)
	}
	sort.Slice(elems, func(i, j int) bool {
		if elems[i].set != elems[j].set {
			return elems[i].set < elems[j].set
		}
		return elems[i].tuple < elems[j].tuple
	})
	counts := setCounts(st.live)
	var sb strings.Builder
	admitted := map[dnsElem]time.Time{}
	for _, e := range elems {
		exp := pend[e]
		cur, ok := st.live[e]
		if ok && !exp.After(cur) {
			continue // already live for at least as long
		}
		if !ok {
			if counts[e.set] >= s.rc.DNSAllow.MaxElements {
				resp.Rejected++
				continue
			}
			counts[e.set]++
		}
		// add (no-op if present) + delete + add refreshes the kernel timeout
		// atomically whether or not the element still exists.
		to := timeoutSecs(exp, now)
		sb.WriteString(elemStmt("add", e, to))
		sb.WriteString(elemStmt("delete", e, 0))
		sb.WriteString(elemStmt("add", e, to))
		admitted[e] = exp
	}
	if len(admitted) > 0 && !s.cfg.DryRun {
		if err := s.runner.Apply(ctx, []byte(sb.String())); err != nil {
			s.logger.Warn("dns_allow element apply failed", "err", err)
			return nil, errors.New("dns_allow apply failed: " + err.Error())
		}
	}
	for e, exp := range admitted {
		st.live[e] = exp
	}
	for t, exp := range pendTriples {
		if cur, ok := st.triples[t]; ok {
			if exp.After(cur) {
				st.triples[t] = exp
			}
			continue
		}
		if len(st.triples) < s.maxTriples() {
			st.triples[t] = exp
		}
	}
	resp.Applied = len(admitted)
	resp.Active = len(st.live)
	return resp, nil
}
