package suricatadataset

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
	"net"
	"os"
	"path/filepath"
	"sort"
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

type recReloader struct {
	calls int
	fail  error
}

func (r *recReloader) Reload(context.Context, Manifest) error { r.calls++; return r.fail }

type failCanary struct{ fail bool }

func (c *failCanary) Verify(ctx context.Context, dir string, m Manifest) error {
	if c.fail {
		return errors.New("canary lookup missed")
	}
	return FileCanary{}.Verify(ctx, dir, m)
}

func decodeLines(t *testing.T, path string, b64 bool) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if l == "" {
			continue
		}
		if b64 {
			d, err := base64.StdEncoding.DecodeString(l)
			if err != nil {
				t.Fatalf("line %q is not base64: %v", l, err)
			}
			l = string(d)
		}
		out = append(out, l)
	}
	return out
}

func TestExportDatasetsManifestAndDigests(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC().Truncate(time.Second)
	dir := filepath.Join(t.TempDir(), "datasets")
	rl := &recReloader{}
	can := &failCanary{}
	x, err := New(Options{Dir: dir, PublicKey: pub, MaxClockSkew: time.Minute, Reloader: rl, Canary: can, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	env1 := signedEnv(t, priv, pub, 1, now, fixtureRules(now.Add(time.Hour).Format(time.RFC3339Nano)))
	if err := x.Export(ctx, env1); err != nil {
		t.Fatal(err)
	}
	cur := filepath.Join(dir, CurrentLink)
	if got := decodeLines(t, filepath.Join(cur, DomainsFile), true); strings.Join(got, ",") != "bad.example.com,plain.example.org" {
		t.Fatalf("domains %v", got)
	}
	if got := decodeLines(t, filepath.Join(cur, SuffixesFile), true); strings.Join(got, ",") != ".tracker.example.org" {
		t.Fatalf("suffixes %v", got)
	}
	if got := decodeLines(t, filepath.Join(cur, IPsFile), false); strings.Join(got, ",") != "2001:db8:66::1,203.0.113.66" {
		t.Fatalf("ips %v", got)
	}
	var m Manifest
	raw, _ := os.ReadFile(filepath.Join(dir, ManifestFile))
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m.PolicyRevision != 1 || m.BundleSHA256 != env1.SHA256 || !m.Invariants["udp443_strict_reject_unchanged"] || !m.Invariants["never_exports_allows"] ||
		len(m.Unexported) != 1 || m.Unexported[0].Value != "198.51.100.0/24" || len(m.Skipped) != 5 {
		t.Fatalf("manifest %+v", m)
	}
	// Host / role / conditional / excepted denies and every allow are absent.
	all := string(raw)
	for _, f := range []string{DomainsFile, SuffixesFile, IPsFile} {
		b, _ := os.ReadFile(filepath.Join(cur, f))
		for _, l := range strings.Split(string(b), "\n") {
			if d, err := base64.StdEncoding.DecodeString(l); err == nil {
				all += string(d) + "\n"
			}
		}
		all += string(b)
	}
	for _, never := range []string{"hostonly.example.com", "roleonly.example.com", "smtp.example.net", "timed.example.net", "cdn.example.net", "quic.example.com"} {
		if strings.Contains(strings.ReplaceAll(all, "\"", ""), never+"\n") {
			t.Fatalf("%s must never be exported", never)
		}
	}
	desired, applied, lastErr := x.Status()
	if desired == "" || desired != applied || lastErr != "" || rl.calls != 1 || x.Adapter().Status != "ok" {
		t.Fatalf("status %s %s %q reloads %d", desired, applied, lastErr, rl.calls)
	}
	v1 := m.Version

	// Idempotent: a new bundle with the same global denies does not reload.
	env2 := signedEnv(t, priv, pub, 2, now.Add(time.Second), append(fixtureRules(now.Add(time.Hour).Format(time.RFC3339Nano)), r("a-new", "host", "ws-1", "allow", "exact_domain", "new.example.com")))
	if err := x.Export(ctx, env2); err != nil || rl.calls != 1 {
		t.Fatalf("same generation re-applied: %v %d", err, rl.calls)
	}
	// A changed set publishes a new version; a failing canary rolls back.
	env3 := signedEnv(t, priv, pub, 3, now.Add(2*time.Second), []protocol.PolicyRule{r("d-new", "global", "", "deny", "exact_domain", "new-bad.example.com")})
	can.fail = true
	if err := x.Export(ctx, env3); err == nil {
		t.Fatal("canary failure must fail the export")
	}
	if target, _ := os.Readlink(cur); target != v1 {
		t.Fatalf("rollback must restore %s, got %s", v1, target)
	}
	d3, a3, _ := x.Status()
	if d3 == a3 || a3 != applied || x.Adapter().Status != "degraded" {
		t.Fatalf("desired/applied after failed canary: %s %s", d3, a3)
	}
	can.fail = false
	if err := x.Export(ctx, env3); err != nil {
		t.Fatal(err)
	}
	if got := decodeLines(t, filepath.Join(cur, DomainsFile), true); strings.Join(got, ",") != "new-bad.example.com" {
		t.Fatalf("domains after gen3 %v", got)
	}
	// Rollback to an older bundle is refused.
	if err := x.Export(ctx, env2); err == nil {
		t.Fatal("rollback must be refused")
	}
	// A restarted exporter keeps the applied digest.
	y, _ := New(Options{Dir: dir, PublicKey: pub, Now: func() time.Time { return now }})
	if _, applied, _ := y.Status(); applied == "" {
		t.Fatal("applied digest not persisted")
	}
	// Old version directories are garbage collected (current + previous kept).
	ents, _ := os.ReadDir(dir)
	versions := 0
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "v-") {
			versions++
		}
	}
	if versions > keepVersions {
		t.Fatalf("%d version dirs kept", versions)
	}
}

func TestExportRejectsForgedEnvelope(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC()
	x, _ := New(Options{Dir: t.TempDir(), PublicKey: pub, MaxClockSkew: time.Minute})
	env := signedEnv(t, other, pub, 1, now, fixtureRules(""))
	if err := x.Export(context.Background(), env); err == nil {
		t.Fatal("forged envelope exported")
	}
	if _, err := os.Lstat(filepath.Join(x.opts.Dir, CurrentLink)); err == nil {
		t.Fatal("nothing may be published for a forged envelope")
	}
}

func TestSocketReloader(t *testing.T) {
	dir, err := os.MkdirTemp("", "sock")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip("unix sockets unavailable:", err)
	}
	defer ln.Close()
	got := make(chan []string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		dec, enc := json.NewDecoder(c), json.NewEncoder(c)
		var seen []string
		for i := 0; i < 2; i++ {
			var m map[string]string
			if dec.Decode(&m) != nil {
				return
			}
			seen = append(seen, m["version"]+m["command"])
			enc.Encode(map[string]string{"return": "OK", "message": "done"})
		}
		got <- seen
	}()
	if err := (SocketReloader{Path: sock, Timeout: 5 * time.Second}).Reload(context.Background(), Manifest{}); err != nil {
		t.Fatal(err)
	}
	if s := <-got; fmt.Sprint(s) != "[0.2 reload-rules]" {
		t.Fatalf("protocol %v", s)
	}
}
