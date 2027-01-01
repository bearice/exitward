package globaldeny

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/protocol"
)

func signedEnv(t *testing.T, priv ed25519.PrivateKey, pub ed25519.PublicKey, rev int64, issued time.Time, rules []protocol.PolicyRule) protocol.AgentPolicyEnvelope {
	t.Helper()
	if rules == nil {
		rules = []protocol.PolicyRule{}
	}
	denies := []protocol.PolicyMandatoryDeny{}
	for _, r := range rules {
		if r.Action == "deny" {
			denies = append(denies, protocol.PolicyMandatoryDeny{RuleID: r.ID, ScopeType: r.ScopeType, ScopeID: r.ScopeID, MatchType: r.MatchType,
				Pattern: r.Pattern, L4Proto: r.L4Proto, DstPort: r.DstPort, ExpiresAt: r.ExpiresAt})
		}
	}
	sort.Slice(denies, func(i, j int) bool { return denies[i].RuleID < denies[j].RuleID })
	b := protocol.AgentPolicyBundle{SchemaVersion: protocol.AgentPolicySchemaV1, AgentID: "gw-x", NetworkID: "net-x",
		PolicyRevision: rev, PolicyRevisionSHA256: fmt.Sprintf("rev-%d", rev), StateVersion: rev, IssuedAt: issued.Format(time.RFC3339Nano),
		ValidUntil: issued.Add(time.Hour).Format(time.RFC3339Nano), KeyID: protocol.ExpectedKeyID(pub), Enforcement: protocol.EnforcementDesiredOnly,
		Content: protocol.AgentPolicyContent{Hosts: []protocol.PolicyHost{{ID: "ws-1", Role: "workstation", Mode: "enforce_whitelist"}},
			AddressBindings: []protocol.PolicyAddressBinding{}, CIDRBindings: []protocol.PolicyCIDRBinding{}, Rules: rules, MandatoryDenies: denies}}
	var err error
	if b.PolicyContentSHA256, err = (protocol.PolicyContent{Hosts: b.Content.Hosts, Rules: b.Content.Rules}).ContentDigest(); err != nil {
		t.Fatal(err)
	}
	if b.ContentSHA256, err = b.Content.ContentDigest(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return protocol.AgentPolicyEnvelope{PayloadJSON: raw, SHA256: hex.EncodeToString(sum[:]), SignatureEd25519: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, raw))}
}

func r(id, scope, scopeID, action, match, pattern string) protocol.PolicyRule {
	return protocol.PolicyRule{ID: id, ScopeType: scope, ScopeID: scopeID, Action: action, MatchType: match, Pattern: pattern, L4Proto: "any", Kind: "manual"}
}

// fixtureRules mixes exportable global denies with everything that must
// never be exported.
func fixtureRules(expires string) []protocol.PolicyRule {
	portDeny := r("d-port", "global", "", "deny", "exact_domain", "smtp.example.net")
	portDeny.L4Proto, portDeny.DstPort = "tcp", 25
	timed := r("d-timed", "global", "", "deny", "exact_domain", "timed.example.net")
	timed.ExpiresAt = expires
	return []protocol.PolicyRule{
		r("d-exact", "global", "", "deny", "exact_domain", "Bad.Example.COM."),
		r("d-suffix", "global", "", "deny", "suffix_domain", "*.tracker.example.org"),
		r("d-suffix-plain", "global", "", "deny", "suffix_domain", "plain.example.org"),
		r("d-ip", "global", "", "deny", "ip_cidr", "203.0.113.66/32"),
		r("d-ip6", "global", "", "deny", "ip_cidr", "2001:db8:66::1"),
		r("d-cidr", "global", "", "deny", "ip_cidr", "198.51.100.0/24"),
		r("d-host", "host", "ws-1", "deny", "exact_domain", "hostonly.example.com"),
		r("d-role", "role", "workstation", "deny", "suffix_domain", "*.roleonly.example.com"),
		portDeny,
		timed,
		r("d-excepted", "global", "", "deny", "suffix_domain", "*.cdn.example.net"),
		r("o-exception", "host", "ws-1", "override_allow", "exact_domain", "assets.cdn.example.net"),
		r("a-quic", "global", "", "allow", "exact_domain", "quic.example.com"),
	}
}

func TestSelectOnlyUnconditionalGlobalDenies(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC().Truncate(time.Second)
	env := signedEnv(t, priv, pub, 3, now, fixtureRules(now.Add(time.Hour).Format(time.RFC3339Nano)))
	b, err := VerifyEnvelope(mustTrust(t, pub), env, now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	set := Select(b, env.SHA256)
	vals := func(es []Entry) []string {
		var out []string
		for _, e := range es {
			out = append(out, e.Value)
		}
		return out
	}
	if got := vals(set.ExactDomains); !reflect.DeepEqual(got, []string{"bad.example.com", "plain.example.org"}) {
		t.Fatalf("exact %v", got)
	}
	if got := vals(set.SuffixDomains); !reflect.DeepEqual(got, []string{"tracker.example.org"}) {
		t.Fatalf("suffix %v", got)
	}
	if got := vals(set.Prefixes); !reflect.DeepEqual(got, []string{"198.51.100.0/24", "2001:db8:66::1/128", "203.0.113.66/32"}) {
		t.Fatalf("prefixes %v", got)
	}
	want := map[string]string{"d-host": SkipScopeNotGlobal, "d-role": SkipScopeNotGlobal, "d-port": SkipConditionalL4,
		"d-timed": SkipConditionalExpiry, "d-excepted": SkipOverrideException}
	if len(set.Skipped) != len(want) {
		t.Fatalf("skipped %+v", set.Skipped)
	}
	for _, s := range set.Skipped {
		if want[s.RuleID] != s.Reason {
			t.Fatalf("skip %+v", s)
		}
	}
	if set.PolicyRevision != 3 || set.BundleSHA256 != env.SHA256 {
		t.Fatalf("linkage %+v", set)
	}
	// Order-independent and stable digest.
	if Digest(set) != Digest(Select(b, env.SHA256)) {
		t.Fatal("digest not stable")
	}
}

func TestOverlaps(t *testing.T) {
	ex := func(n string) target { return target{kind: "exact", name: n} }
	sf := func(n string) target { return target{kind: "suffix", name: n} }
	cases := []struct {
		d, o target
		want bool
	}{
		{ex("a.example.com"), ex("a.example.com"), true},
		{ex("a.example.com"), sf("example.com"), true},
		{ex("example.com"), sf("example.com"), false}, // suffix never covers the apex
		{sf("example.com"), ex("x.example.com"), true},
		{sf("example.com"), ex("example.com"), false},
		{sf("example.com"), sf("a.example.com"), true},
		{sf("a.example.com"), sf("example.com"), true},
		{sf("example.com"), sf("example.org"), false},
	}
	for i, c := range cases {
		if got := overlaps(c.d, c.o); got != c.want {
			t.Errorf("case %d: %v", i, got)
		}
	}
}

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	if err := WriteFileAtomic(p, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(p, []byte("two"), 0o644); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	ents, _ := os.ReadDir(dir)
	if string(raw) != "two" || len(ents) != 1 {
		t.Fatalf("content %q entries %d", raw, len(ents))
	}
}

func mustTrust(t *testing.T, pub ed25519.PublicKey) *protocol.PolicyTrust {
	t.Helper()
	tr, err := protocol.Ed25519Trust(pub)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}
