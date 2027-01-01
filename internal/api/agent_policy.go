package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

type cachedAgentPolicy struct {
	envelope   protocol.AgentPolicyEnvelope
	bundle     protocol.AgentPolicyBundle
	validUntil time.Time
	issuedAt   time.Time
}
type agentPolicyCache struct {
	mu      sync.Mutex
	entries map[string]*agentPolicyEntry
}
type agentPolicyEntry struct {
	mu     sync.Mutex
	cached cachedAgentPolicy
	exists bool
}

func (c *agentPolicyCache) entry(key string) *agentPolicyEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[string]*agentPolicyEntry{}
	}
	e := c.entries[key]
	if e == nil {
		e = &agentPolicyEntry{}
		c.entries[key] = e
	}
	return e
}

func (s *Server) handleAgentPolicy(w http.ResponseWriter, r *http.Request) {
	if !s.requirePolicy(w) {
		return
	}
	ag, err := s.auth.AuthenticateAgent(authz.ExtractBearer(r.Header.Get("Authorization")))
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized agent")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	key := ag.AgentID + "\x00" + ag.NetworkID
	entry := s.agentPolicies.entry(key)
	// Serialize the snapshot read and cache replacement. Otherwise a slow
	// earlier read could overwrite a newer signed bundle after it commits.
	entry.mu.Lock()
	defer entry.mu.Unlock()
	now := time.Now().UTC()
	var hosts []store.HostRecord
	var rules []store.PolicyRuleRecord
	var addrs []store.AddressBinding
	var cidrs []store.HostCIDRBinding
	var latest *store.PolicyRevisionRecord
	var state int64
	err = s.store.WithPolicyReadSnapshot(r.Context(), func(tx store.PolicyTx) error {
		var e error
		state, e = tx.ReadStateVersion(r.Context(), ag.NetworkID)
		if e != nil {
			return e
		}
		hosts, e = tx.ListHostsSnapshot(r.Context(), ag.NetworkID)
		if e != nil {
			return e
		}
		rules, e = tx.ListActiveRules(r.Context(), ag.NetworkID, now)
		if e != nil {
			return e
		}
		addrs, e = tx.ListActiveAddressBindings(r.Context(), ag.NetworkID)
		if e != nil {
			return e
		}
		cidrs, e = tx.ListCIDRBindings(r.Context(), ag.NetworkID)
		if e != nil {
			return e
		}
		latest, e = tx.LatestRevision(r.Context(), ag.NetworkID)
		if errors.Is(e, store.ErrNotFound) {
			return nil
		}
		return e
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	content := protocol.AgentPolicyContent{Hosts: make([]protocol.PolicyHost, 0, len(hosts)), AddressBindings: make([]protocol.PolicyAddressBinding, 0, len(addrs)), CIDRBindings: make([]protocol.PolicyCIDRBinding, 0, len(cidrs)), Rules: make([]protocol.PolicyRule, 0, len(rules)), MandatoryDenies: make([]protocol.PolicyMandatoryDeny, 0)}
	present := map[string]bool{}
	for _, h := range hosts {
		content.Hosts = append(content.Hosts, protocol.PolicyHost{ID: h.ID, Role: h.Role, Mode: h.Mode, Protected: h.Protected, L7Inspect: h.L7Inspect})
		present[h.ID] = true
	}
	for _, a := range addrs {
		if present[a.HostID] {
			content.AddressBindings = append(content.AddressBindings, protocol.PolicyAddressBinding{HostID: a.HostID, IP: a.IP, Source: a.Source})
		}
	}
	cidrSeen := map[string]bool{}
	for _, c := range cidrs {
		if present[c.HostID] {
			content.CIDRBindings = append(content.CIDRBindings, protocol.PolicyCIDRBinding{HostID: c.HostID, CIDR: c.CIDR})
			cidrSeen[c.CIDR] = true
		}
	}
	for _, h := range s.cfg.StaticHosts {
		if h.NetworkID != ag.NetworkID || !present[h.ID] {
			continue
		}
		for _, c := range h.CIDRs {
			if !cidrSeen[c] {
				content.CIDRBindings = append(content.CIDRBindings, protocol.PolicyCIDRBinding{HostID: h.ID, CIDR: c})
				cidrSeen[c] = true
			}
		}
	}
	for _, r := range rules {
		kind := r.Kind
		if kind == "" {
			kind = "permanent"
		}
		pr := protocol.PolicyRule{ID: r.ID, ScopeType: r.ScopeType, ScopeID: r.ScopeID, Action: r.Action, MatchType: r.MatchType, Pattern: r.Pattern, L4Proto: r.L4Proto, DstPort: r.DstPort, Kind: kind}
		if r.ExpiresAt != nil {
			pr.ExpiresAt = r.ExpiresAt.UTC().Format(time.RFC3339)
		}
		content.Rules = append(content.Rules, pr)
		if r.Action == "deny" {
			content.MandatoryDenies = append(content.MandatoryDenies, protocol.PolicyMandatoryDeny{RuleID: pr.ID, ScopeType: pr.ScopeType, ScopeID: pr.ScopeID, MatchType: pr.MatchType, Pattern: pr.Pattern, L4Proto: pr.L4Proto, DstPort: pr.DstPort, ExpiresAt: pr.ExpiresAt})
		}
	}
	sort.Slice(content.Hosts, func(i, j int) bool { return content.Hosts[i].ID < content.Hosts[j].ID })
	sort.Slice(content.AddressBindings, func(i, j int) bool {
		a, b := content.AddressBindings[i], content.AddressBindings[j]
		if a.HostID != b.HostID {
			return a.HostID < b.HostID
		}
		if a.IP != b.IP {
			return a.IP < b.IP
		}
		return a.Source < b.Source
	})
	sort.Slice(content.CIDRBindings, func(i, j int) bool {
		a, b := content.CIDRBindings[i], content.CIDRBindings[j]
		if a.HostID != b.HostID {
			return a.HostID < b.HostID
		}
		return a.CIDR < b.CIDR
	})
	sort.Slice(content.Rules, func(i, j int) bool { return content.Rules[i].ID < content.Rules[j].ID })
	sort.Slice(content.MandatoryDenies, func(i, j int) bool { return content.MandatoryDenies[i].RuleID < content.MandatoryDenies[j].RuleID })
	cd, err := content.ContentDigest()
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	pcd, err := (protocol.PolicyContent{Hosts: content.Hosts, Rules: content.Rules}).ContentDigest()
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	b := protocol.AgentPolicyBundle{SchemaVersion: protocol.AgentPolicySchemaV1, AgentID: ag.AgentID, NetworkID: ag.NetworkID, StateVersion: state, PolicyContentSHA256: pcd, ContentSHA256: cd, KeyID: s.policy.Signer().KeyID(), Enforcement: protocol.EnforcementDesiredOnly, Content: content}
	if latest != nil {
		b.PolicyRevision = latest.Revision
		b.PolicyRevisionSHA256 = latest.SHA256
	}
	ttl := time.Duration(s.cfg.Policy.WithDefaults().RevisionValiditySec) * time.Second
	cached, ok := entry.cached, entry.exists
	fresh := ok && cached.bundle.ContentSHA256 == b.ContentSHA256 && cached.bundle.PolicyRevision == b.PolicyRevision && cached.bundle.PolicyRevisionSHA256 == b.PolicyRevisionSHA256 && cached.bundle.StateVersion == b.StateVersion && cached.validUntil.Sub(now) >= ttl/2
	if !fresh {
		issued := now
		if ok && !issued.After(cached.issuedAt) {
			issued = cached.issuedAt.Add(time.Nanosecond)
		}
		b.IssuedAt = issued.Format(time.RFC3339Nano)
		b.ValidUntil = issued.Add(ttl).Format(time.RFC3339Nano)
		raw, e := json.Marshal(b)
		if e != nil {
			writeError(w, 500, e.Error())
			return
		}
		// Both signatures cover the exact payload bytes; the ML-DSA-65 one
		// lives beside payload_json so v0.14.0 verifiers are unaffected.
		ds, e := s.policy.Signer().SignDual(raw, protocol.MLDSA65ContextAgentPolicy)
		if e != nil {
			writeError(w, 500, e.Error())
			return
		}
		env := protocol.AgentPolicyEnvelope{PayloadJSON: raw, SHA256: ds.SHA256, SignatureEd25519: ds.SignatureEd25519, SignatureMLDSA65: ds.SignatureMLDSA65, MLDSA65KeyID: ds.MLDSA65KeyID}
		cached = cachedAgentPolicy{envelope: env, bundle: b, issuedAt: issued, validUntil: issued.Add(ttl)}
		entry.cached, entry.exists = cached, true
	}
	w.Header().Set("ETag", "\""+cached.envelope.SHA256+"\"")
	if r.Header.Get("If-None-Match") == w.Header().Get("ETag") {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeJSON(w, http.StatusOK, cached.envelope)
}
