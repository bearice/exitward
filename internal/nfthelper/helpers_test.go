package nfthelper

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/protocol"
)

// TestMain doubles as a fake nft binary for ExecRunner tests: when re-executed
// with FAKE_NFT_OUT set, it records argv and stdin and exits.
func TestMain(m *testing.M) {
	if out := os.Getenv("FAKE_NFT_OUT"); out != "" {
		stdin, _ := io.ReadAll(os.Stdin)
		rec, _ := json.Marshal(map[string]any{"args": os.Args[1:], "stdin": string(stdin)})
		_ = os.WriteFile(out, rec, 0o600)
		if os.Getenv("FAKE_NFT_FAIL") != "" {
			os.Stderr.WriteString("Error: syntax error, unexpected junk\n")
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type testKey struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newTestKey(t *testing.T) testKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{pub, priv}
}

var testNow = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

type bundleOpts struct {
	agentID, networkID string
	rev, state         int64
	revSHA             string
	issued             time.Time
	validity           time.Duration
	hosts              []protocol.PolicyHost
	addrs              []protocol.PolicyAddressBinding
	cidrs              []protocol.PolicyCIDRBinding
	rules              []protocol.PolicyRule
}

func defaultOpts() bundleOpts {
	return bundleOpts{agentID: "gw-test", networkID: "net-test", rev: 1, state: 1, revSHA: "rev-1", issued: testNow, validity: time.Hour}
}

func makeBundle(k testKey, o bundleOpts) protocol.AgentPolicyBundle {
	if o.hosts == nil {
		o.hosts = []protocol.PolicyHost{}
	}
	if o.addrs == nil {
		o.addrs = []protocol.PolicyAddressBinding{}
	}
	if o.cidrs == nil {
		o.cidrs = []protocol.PolicyCIDRBinding{}
	}
	if o.rules == nil {
		o.rules = []protocol.PolicyRule{}
	}
	denies := []protocol.PolicyMandatoryDeny{}
	for _, r := range o.rules {
		if r.Action == "deny" {
			denies = append(denies, protocol.PolicyMandatoryDeny{RuleID: r.ID, ScopeType: r.ScopeType, ScopeID: r.ScopeID, MatchType: r.MatchType, Pattern: r.Pattern, L4Proto: r.L4Proto, DstPort: r.DstPort, ExpiresAt: r.ExpiresAt})
		}
	}
	sort.Slice(denies, func(i, j int) bool { return denies[i].RuleID < denies[j].RuleID })
	b := protocol.AgentPolicyBundle{SchemaVersion: protocol.AgentPolicySchemaV1, AgentID: o.agentID, NetworkID: o.networkID,
		PolicyRevision: o.rev, PolicyRevisionSHA256: o.revSHA, StateVersion: o.state,
		IssuedAt: o.issued.Format(time.RFC3339Nano), ValidUntil: o.issued.Add(o.validity).Format(time.RFC3339Nano),
		KeyID: protocol.ExpectedKeyID(k.pub), Enforcement: protocol.EnforcementDesiredOnly,
		Content: protocol.AgentPolicyContent{Hosts: o.hosts, AddressBindings: o.addrs, CIDRBindings: o.cidrs, Rules: o.rules, MandatoryDenies: denies}}
	b.PolicyContentSHA256, _ = (protocol.PolicyContent{Hosts: b.Content.Hosts, Rules: b.Content.Rules}).ContentDigest()
	b.ContentSHA256, _ = b.Content.ContentDigest()
	return b
}

func signBundle(k testKey, b protocol.AgentPolicyBundle) protocol.AgentPolicyEnvelope {
	raw, _ := json.Marshal(b)
	sum := sha256.Sum256(raw)
	return protocol.AgentPolicyEnvelope{PayloadJSON: raw, SHA256: hex.EncodeToString(sum[:]), SignatureEd25519: base64.StdEncoding.EncodeToString(ed25519.Sign(k.priv, raw))}
}

func makeEnvelope(k testKey, o bundleOpts) protocol.AgentPolicyEnvelope {
	return signBundle(k, makeBundle(k, o))
}

// fakeRunner records nft invocations without touching the kernel.
type fakeRunner struct {
	mu       sync.Mutex
	checks   [][]byte
	applies  [][]byte
	checkErr error
	applyErr error
}

func (f *fakeRunner) Check(_ context.Context, s []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checks = append(f.checks, append([]byte(nil), s...))
	return f.checkErr
}

func (f *fakeRunner) Apply(_ context.Context, s []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applies = append(f.applies, append([]byte(nil), s...))
	return f.applyErr
}

func (f *fakeRunner) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.checks), len(f.applies)
}

var errFake = errors.New("fake nft failure")

func intp(v int) *int { return &v }

var quietLogger = slog.New(slog.NewTextHandler(io.Discard, nil))

func testConfig(t *testing.T, k testKey) *Config {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{
		SocketPath: "/run/exitward/test.sock", AllowedGID: intp(990),
		PublicKey: base64.StdEncoding.EncodeToString(k.pub), HWMPath: t.TempDir() + "/policy.hwm", NFTPath: exe,
		NetworkID:            "net-test",
		LocalCIDRs:           []string{"192.0.2.0/24", "2001:db8:1::/64"},
		GatewayIPs:           []string{"192.0.2.1", "2001:db8:1::1"},
		LANInterfaces:        []string{"lan0"},
		WANInterfaces:        []string{"wan0"},
		StrictBootstrapCIDRs: []string{"192.0.2.128/25"},
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func newTestServer(t *testing.T, k testKey, mutate func(*Config)) (*Server, *fakeRunner, *Config) {
	t.Helper()
	cfg := testConfig(t, k)
	if mutate != nil {
		mutate(cfg)
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	fr := &fakeRunner{}
	s, err := NewServer(cfg, fr, quietLogger)
	if err != nil {
		t.Fatal(err)
	}
	s.SetClock(func() time.Time { return testNow })
	return s, fr, cfg
}
