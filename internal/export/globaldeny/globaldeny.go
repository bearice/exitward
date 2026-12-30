// Package globaldeny selects the subset of a verified AgentPolicyBundle that
// external data planes (Suricata datasets, DNS RPZ) may enforce: ONLY
// unconditional global denies. Anything scoped to a host or role, limited
// to a protocol / port, time-limited, or shadowed by an override_allow
// exception is refused, because a sensor or resolver that sees every client
// cannot express "deny for everyone except this host" — exporting it would
// either leak a per-host exception or over-block. The package also provides
// the crash-safe file write shared by the exporters.
package globaldeny

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/protocol"
)

// Skip reasons.
const (
	SkipScopeNotGlobal    = "scope_not_global"
	SkipConditionalExpiry = "conditional_expiry"
	SkipConditionalL4     = "conditional_proto_port"
	SkipOverrideException = "override_allow_exception"
	SkipInvalidPattern    = "invalid_pattern"
	SkipUnsupportedMatch  = "unsupported_match_type"
)

// Entry is one exported deny.
type Entry struct {
	RuleID string `json:"rule_id"`
	// Value is the canonical form: a lowercase LDH domain (exact), the
	// base domain of a "*.base" suffix rule, or a masked IP prefix.
	Value string `json:"value"`
}

// Skipped records a deny rule that was deliberately not exported.
type Skipped struct {
	RuleID string `json:"rule_id"`
	Reason string `json:"reason"`
}

// Set is the exportable global-deny state of one bundle.
type Set struct {
	PolicyRevision int64     `json:"policy_revision"`
	BundleSHA256   string    `json:"bundle_sha256"`
	ExactDomains   []Entry   `json:"exact_domains"`
	SuffixDomains  []Entry   `json:"suffix_domains"` // strict subdomains of Value (never the apex)
	Prefixes       []Entry   `json:"prefixes"`
	Skipped        []Skipped `json:"skipped"`
}

// VerifyEnvelope verifies env with the pinned key (independently of the
// agent's policy syncer) and returns the bundle.
func VerifyEnvelope(pub ed25519.PublicKey, env protocol.AgentPolicyEnvelope, now time.Time, skew time.Duration) (*protocol.AgentPolicyBundle, error) {
	return protocol.VerifyAgentPolicyEnvelope(pub, env, now, skew)
}

// ldh reports whether s is a lowercase LDH dotted name (zone-file safe).
func ldh(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func canonicalDomain(p string) (string, bool) {
	n, err := domain.Normalize(p)
	if err != nil || !ldh(n) {
		return "", false
	}
	return n, true
}

// target is a canonical deny or override pattern.
type target struct {
	kind   string // "exact", "suffix", "prefix"
	name   string
	prefix netip.Prefix
}

func parseTarget(matchType, pattern string) (target, string) {
	switch matchType {
	case "exact_domain":
		n, ok := canonicalDomain(pattern)
		if !ok {
			return target{}, SkipInvalidPattern
		}
		return target{kind: "exact", name: n}, ""
	case "suffix_domain":
		p := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pattern), "."))
		if base, ok := strings.CutPrefix(p, "*."); ok {
			n, ok := canonicalDomain(base)
			if !ok {
				return target{}, SkipInvalidPattern
			}
			return target{kind: "suffix", name: n}, ""
		}
		// eval: a suffix pattern without "*." matches only the exact name.
		n, ok := canonicalDomain(p)
		if !ok {
			return target{}, SkipInvalidPattern
		}
		return target{kind: "exact", name: n}, ""
	case "ip_cidr":
		s := strings.TrimSpace(pattern)
		if pfx, err := netip.ParsePrefix(s); err == nil {
			if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
				pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
			}
			return target{kind: "prefix", prefix: pfx.Masked()}, ""
		}
		if a, ok := domain.CanonicalIP(s); ok {
			return target{kind: "prefix", prefix: netip.PrefixFrom(a, a.BitLen())}, ""
		}
		return target{}, SkipInvalidPattern
	default:
		return target{}, SkipUnsupportedMatch
	}
}

// underOrEqual reports whether name equals base or is a subdomain of it.
func underOrEqual(name, base string) bool {
	return name == base || strings.HasSuffix(name, "."+base)
}

// overlaps reports whether an override_allow target can exempt some
// destination the deny target covers.
func overlaps(d, o target) bool {
	switch d.kind {
	case "exact":
		switch o.kind {
		case "exact":
			return d.name == o.name
		case "suffix":
			return strings.HasSuffix(d.name, "."+o.name)
		}
	case "suffix":
		switch o.kind {
		case "exact":
			return strings.HasSuffix(o.name, "."+d.name)
		case "suffix":
			return underOrEqual(o.name, d.name) || underOrEqual(d.name, o.name)
		}
	case "prefix":
		return o.kind == "prefix" && d.prefix.Overlaps(o.prefix)
	}
	return false
}

// Select returns the unconditional global denies of a verified bundle.
// Host- and role-scoped denies are refused (recorded as skipped).
func Select(b *protocol.AgentPolicyBundle, bundleSHA256 string) Set {
	set := Set{PolicyRevision: b.PolicyRevision, BundleSHA256: bundleSHA256,
		ExactDomains: []Entry{}, SuffixDomains: []Entry{}, Prefixes: []Entry{}, Skipped: []Skipped{}}
	var overrides []target
	for _, r := range b.Content.Rules {
		if r.Action != "override_allow" {
			continue
		}
		if t, reason := parseTarget(r.MatchType, r.Pattern); reason == "" {
			overrides = append(overrides, t)
		}
	}
	seen := map[string]bool{}
	for _, r := range b.Content.Rules {
		if r.Action != "deny" {
			continue
		}
		skip := func(reason string) { set.Skipped = append(set.Skipped, Skipped{RuleID: r.ID, Reason: reason}) }
		switch {
		case r.ScopeType != "global":
			skip(SkipScopeNotGlobal)
			continue
		case r.ExpiresAt != "":
			skip(SkipConditionalExpiry)
			continue
		case (r.L4Proto != "" && r.L4Proto != "any") || r.DstPort != 0:
			skip(SkipConditionalL4)
			continue
		}
		t, reason := parseTarget(r.MatchType, r.Pattern)
		if reason != "" {
			skip(reason)
			continue
		}
		exception := false
		for _, o := range overrides {
			if overlaps(t, o) {
				exception = true
				break
			}
		}
		if exception {
			skip(SkipOverrideException)
			continue
		}
		var key string
		e := Entry{RuleID: r.ID}
		switch t.kind {
		case "exact":
			e.Value, key = t.name, "e:"+t.name
		case "suffix":
			e.Value, key = t.name, "s:"+t.name
		default:
			e.Value, key = t.prefix.String(), "p:"+t.prefix.String()
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		switch t.kind {
		case "exact":
			set.ExactDomains = append(set.ExactDomains, e)
		case "suffix":
			set.SuffixDomains = append(set.SuffixDomains, e)
		default:
			set.Prefixes = append(set.Prefixes, e)
		}
	}
	for _, l := range [][]Entry{set.ExactDomains, set.SuffixDomains, set.Prefixes} {
		sort.Slice(l, func(i, j int) bool { return l[i].Value < l[j].Value })
	}
	sort.Slice(set.Skipped, func(i, j int) bool { return set.Skipped[i].RuleID < set.Skipped[j].RuleID })
	return set
}

// Digest hashes the canonical JSON of v.
func Digest(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err) // only plain data types are hashed
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// WriteFileAtomic writes data to path via a temp file in the same
// directory: write, fsync, rename over path, then fsync the directory, so a
// crash leaves either the old or the new file, never a torn one.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return SyncDir(dir)
}

// SyncDir fsyncs a directory so a rename inside it is durable.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil && !errors.Is(err, os.ErrInvalid) {
		return fmt.Errorf("fsync %s: %w", dir, err)
	}
	return nil
}
