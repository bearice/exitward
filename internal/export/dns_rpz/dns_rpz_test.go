package dnsrpz

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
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

var soaRE = regexp.MustCompile(`@ IN SOA localhost\. hostmaster\.localhost\. \( (\d+) 3600 600 86400 60 \)`)

func zoneSerial(t *testing.T, path string) uint32 {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	m := soaRE.FindStringSubmatch(string(raw))
	if m == nil {
		t.Fatalf("no SOA in zone:\n%s", raw)
	}
	n, _ := strconv.ParseUint(m[1], 10, 32)
	return uint32(n)
}

type rec struct {
	serials []uint32
	fail    error
}

func (r *rec) Reload(_ context.Context, _ string, s uint32) error {
	r.serials = append(r.serials, s)
	return r.fail
}

func TestRPZZoneContentAndMonotonicSerial(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	base := time.Now().UTC().Truncate(time.Second)
	clock := base
	dir := t.TempDir()
	zone := filepath.Join(dir, "exitward.rpz")
	statePath := filepath.Join(dir, "state", "rpz.json")
	rl := &rec{}
	opts := Options{Path: zone, StatePath: statePath, Zone: "rpz.exitward.", TTL: 60, PublicKey: pub, MaxClockSkew: time.Minute, Reloader: rl,
		Now: func() time.Time { return clock }}
	x, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	envA := signedEnv(t, priv, pub, 1, base, fixtureRules(base.Add(time.Hour).Format(time.RFC3339Nano)))
	if err := x.Export(ctx, envA); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(zone)
	z := string(raw)
	for _, want := range []string{"$ORIGIN rpz.exitward.\n", "$TTL 60\n", "@ IN NS localhost.\n",
		"bad.example.com IN CNAME .\n", "plain.example.org IN CNAME .\n", "*.tracker.example.org IN CNAME .\n"} {
		if !strings.Contains(z, want) {
			t.Fatalf("zone missing %q:\n%s", want, z)
		}
	}
	// Never exported: host/role/conditional/excepted denies, IP denies, allows.
	for _, never := range []string{"hostonly", "roleonly", "smtp.example.net", "timed.example.net", "cdn.example.net", "quic.example.com", "203.0.113.66", "198.51.100"} {
		if strings.Contains(z, never) {
			t.Fatalf("%s must not be in the zone:\n%s", never, z)
		}
	}
	if strings.Contains(z, "\ntracker.example.org IN") {
		t.Fatal("suffix deny must not cover the apex")
	}
	s1 := zoneSerial(t, zone)
	st := x.State()
	if st.Serial != s1 || st.AppliedDigest == "" || st.AppliedDigest != st.DesiredDigest || len(rl.serials) != 1 || x.Adapter().Status != "ok" {
		t.Fatalf("state %+v reloads %v", st, rl.serials)
	}

	// Unchanged content (new revision, same global denies): no rewrite.
	envA2 := signedEnv(t, priv, pub, 2, base.Add(time.Second), append(fixtureRules(base.Add(time.Hour).Format(time.RFC3339Nano)), r("a-x", "host", "ws-1", "allow", "exact_domain", "x.example.com")))
	if err := x.Export(ctx, envA2); err != nil || zoneSerial(t, zone) != s1 || len(rl.serials) != 1 {
		t.Fatalf("unchanged content rewrote the zone: %v", err)
	}

	// New content, with the wall clock stepping BACKWARDS: serial still grows.
	clock = base.Add(-48 * time.Hour)
	envB := signedEnv(t, priv, pub, 3, base.Add(2*time.Second), []protocol.PolicyRule{r("d-b", "global", "", "deny", "exact_domain", "only-b.example.com")})
	opts.MaxClockSkew = 72 * time.Hour
	x.opts.MaxClockSkew = opts.MaxClockSkew
	clock = base.Add(3 * time.Second)
	if err := x.Export(ctx, envB); err != nil {
		t.Fatal(err)
	}
	s2 := zoneSerial(t, zone)
	if s2 <= s1 {
		t.Fatalf("serial did not increase: %d -> %d", s1, s2)
	}

	// Policy rollback / content revert to exactly zone A: the serial still
	// strictly increases (never reused), even with a clock far in the past.
	clock = base.Add(4 * time.Second)
	envRevert := signedEnv(t, priv, pub, 4, base.Add(3*time.Second), fixtureRules(base.Add(time.Hour).Format(time.RFC3339Nano)))
	clock = base.Add(-1000 * time.Hour)
	x.opts.MaxClockSkew = 2000 * time.Hour
	if err := x.Export(ctx, envRevert); err != nil {
		t.Fatal(err)
	}
	s3 := zoneSerial(t, zone)
	if s3 <= s2 {
		t.Fatalf("revert reused or lowered the serial: %d -> %d", s2, s3)
	}
	// Even an older (lower-revision) bundle with content A forces a write
	// with a fresh serial when the applied content differs.
	if err := x.Export(ctx, envB); err != nil {
		t.Fatal(err)
	}
	if err := x.Export(ctx, envA); err != nil {
		t.Fatal(err)
	}
	s4 := zoneSerial(t, zone)
	if s4 <= s3+1 {
		t.Fatalf("serials not strictly increasing across rewrites: %d -> %d", s3, s4)
	}

	// Restart: the persisted serial continues upward.
	y, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	y.opts.Now = func() time.Time { return base.Add(-1000 * time.Hour) }
	y.opts.MaxClockSkew = 2000 * time.Hour
	if err := y.Export(ctx, envB); err != nil {
		t.Fatal(err)
	}
	if s5 := zoneSerial(t, zone); s5 <= s4 {
		t.Fatalf("serial after restart %d <= %d", s5, s4)
	}

	// A failed reload burns the serial but leaves applied != desired.
	rl.fail = errors.New("resolver unreachable")
	y.opts.Reloader = rl
	before := y.State()
	if err := y.Export(ctx, envA); err == nil {
		t.Fatal("reload failure must surface")
	}
	after := y.State()
	if after.Serial <= before.Serial || after.AppliedDigest == after.DesiredDigest || y.Adapter().Status != "degraded" {
		t.Fatalf("after failed reload %+v", after)
	}
	rl.fail = nil
	if err := y.Export(ctx, envA); err != nil {
		t.Fatal(err)
	}
	if final := y.State(); final.Serial <= after.Serial || final.AppliedDigest != final.DesiredDigest {
		t.Fatalf("retry %+v", final)
	}

	// No temp files are left behind.
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("leftover temp file %s", e.Name())
		}
	}
}

func TestRPZRefusesCorruptStateAndBadZone(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	st := filepath.Join(dir, "s.json")
	os.WriteFile(st, []byte("{not json"), 0o600)
	if _, err := New(Options{Path: filepath.Join(dir, "z"), StatePath: st, PublicKey: pub}); err == nil {
		t.Fatal("corrupt state must not reset the serial")
	}
	for _, z := range []string{"rpz.exitward", "bad zone.", "x;y."} {
		if _, err := New(Options{Path: filepath.Join(dir, "z"), StatePath: filepath.Join(dir, "ok.json"), Zone: z, PublicKey: pub}); err == nil {
			t.Fatalf("zone %q must be rejected", z)
		}
	}
}
