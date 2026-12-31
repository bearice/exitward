package nfthelper

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/protocol"
)

func dnsFixture() bundleOpts {
	o := defaultOpts()
	o.hosts = []protocol.PolicyHost{
		{ID: "ws-a", Role: "workstation", Mode: "enforce_whitelist", L7Inspect: "none"},
		{ID: "srv-b", Role: "server", Mode: "enforce_whitelist"},
		{ID: "iot-o", Role: "iot", Mode: "observe"},
	}
	o.addrs = []protocol.PolicyAddressBinding{
		{HostID: "ws-a", IP: "192.0.2.10", Source: "static"},
		{HostID: "ws-a", IP: "2001:db8:1::10", Source: "static"},
		{HostID: "srv-b", IP: "192.0.2.11", Source: "static"},
		{HostID: "iot-o", IP: "192.0.2.20", Source: "static"},
	}
	o.rules = []protocol.PolicyRule{
		{ID: "r-a-exact", ScopeType: "host", ScopeID: "ws-a", Action: "allow", MatchType: "exact_domain", Pattern: "api.example.com", L4Proto: "tcp", DstPort: 443, Kind: "manual"},
		{ID: "r-suffix", ScopeType: "role", ScopeID: "workstation", Action: "allow", MatchType: "suffix_domain", Pattern: "*.cdn.example.net", L4Proto: "any", Kind: "manual"},
		{ID: "r-ntp", ScopeType: "global", Action: "allow", MatchType: "exact_domain", Pattern: "ntp.example.org", L4Proto: "udp", DstPort: 123, Kind: "manual"},
		{ID: "r-mqtt-udp", ScopeType: "host", ScopeID: "srv-b", Action: "allow", MatchType: "exact_domain", Pattern: "mq.example.org", L4Proto: "tcp", Kind: "manual"},
		{ID: "r-temp", ScopeType: "host", ScopeID: "ws-a", Action: "allow", MatchType: "exact_domain", Pattern: "temp.example.com", L4Proto: "tcp", DstPort: 8883, Kind: "grant_temp", ExpiresAt: testNow.Add(120 * time.Second).Format(time.RFC3339Nano)},
		{ID: "r-expired", ScopeType: "host", ScopeID: "ws-a", Action: "allow", MatchType: "exact_domain", Pattern: "old.example.com", L4Proto: "any", Kind: "grant_temp", ExpiresAt: testNow.Add(-time.Second).Format(time.RFC3339Nano)},
		{ID: "r-deny-bad", ScopeType: "global", Action: "deny", MatchType: "exact_domain", Pattern: "bad.cdn.example.net", L4Proto: "any", Kind: "manual"},
		{ID: "r-deny-blocked", ScopeType: "global", Action: "deny", MatchType: "exact_domain", Pattern: "blocked.example.com", L4Proto: "any", Kind: "manual"},
		{ID: "r-allow-blocked", ScopeType: "host", ScopeID: "ws-a", Action: "allow", MatchType: "exact_domain", Pattern: "blocked.example.com", L4Proto: "tcp", DstPort: 80, Kind: "manual"},
		{ID: "r-override-blocked", ScopeType: "host", ScopeID: "ws-a", Action: "override_allow", MatchType: "exact_domain", Pattern: "blocked.example.com", L4Proto: "tcp", DstPort: 22, Kind: "manual"},
		{ID: "r-deny-ip", ScopeType: "global", Action: "deny", MatchType: "ip_cidr", Pattern: "198.51.100.0/24", L4Proto: "any", Kind: "manual"},
	}
	return o
}

func enableDNSAllow(c *Config) { c.DNSAllow.Enabled = true }

func obs(client, qname string, answers ...protocol.NFTHelperDNSAnswer) protocol.NFTHelperDNSObservation {
	return protocol.NFTHelperDNSObservation{ClientIP: client, QName: qname, Answers: answers}
}

func ans(ip string, ttl int64) protocol.NFTHelperDNSAnswer {
	return protocol.NFTHelperDNSAnswer{IP: ip, TTLSec: ttl}
}

func dnsAllow(t *testing.T, s *Server, o ...protocol.NFTHelperDNSObservation) *protocol.NFTHelperDNSAllowResponse {
	t.Helper()
	resp, err := s.DNSAllow(context.Background(), protocol.NFTHelperDNSAllowRequest{Observations: o})
	if err != nil {
		t.Fatalf("dns-allow: %v", err)
	}
	return resp
}

func lastApply(fr *fakeRunner) string {
	fr.mu.Lock()
	defer fr.mu.Unlock()
	if len(fr.applies) == 0 {
		return ""
	}
	return string(fr.applies[len(fr.applies)-1])
}

func TestDNSAllowNoopWhenDisabledOrBootstrap(t *testing.T) {
	k := newTestKey(t)
	s, fr, _ := newTestServer(t, k, nil)
	stageCommit(t, s, makeEnvelope(k, dnsFixture()))
	_, before := fr.counts()
	if r := dnsAllow(t, s, obs("192.0.2.10", "api.example.com", ans("203.0.113.5", 300))); r.Disabled == "" || r.Applied != 0 {
		t.Fatalf("disabled dns_allow must be a no-op: %+v", r)
	}
	if _, after := fr.counts(); after != before {
		t.Fatal("disabled dns_allow must not touch nft")
	}

	s2, fr2, _ := newTestServer(t, k, enableDNSAllow)
	if err := s2.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r := dnsAllow(t, s2, obs("192.0.2.10", "api.example.com", ans("203.0.113.5", 300))); r.Disabled == "" || r.Applied != 0 {
		t.Fatalf("bootstrap mode must be a no-op: %+v", r)
	}
	if _, a := fr2.counts(); a != 1 {
		t.Fatalf("only the bootstrap ruleset may be applied, got %d applies", a)
	}
}

func TestDNSAllowHelperSideEvaluation(t *testing.T) {
	k := newTestKey(t)
	s, fr, _ := newTestServer(t, k, enableDNSAllow)
	stageCommit(t, s, makeEnvelope(k, dnsFixture()))

	cases := []struct {
		name    string
		o       protocol.NFTHelperDNSObservation
		applied int
		want    []string
	}{
		{"exact host rule, ttl+grace", obs("192.0.2.10", "API.Example.com.", ans("203.0.113.5", 300)), 1,
			[]string{"add element inet exitward dns_allow_l4_v4 { 192.0.2.10 . 203.0.113.5 . 6 . 443 timeout 330s }"}},
		{"per-host isolation: other enforced host", obs("192.0.2.11", "api.example.com", ans("203.0.113.5", 300)), 0, nil},
		{"observe host never gets entries", obs("192.0.2.20", "a.cdn.example.net", ans("203.0.113.6", 300)), 0, nil},
		{"unknown client", obs("192.0.2.99", "a.cdn.example.net", ans("203.0.113.6", 300)), 0, nil},
		{"suffix rule any proto, min ttl clamp", obs("192.0.2.10", "x.a.cdn.example.net", ans("203.0.113.6", 5)), 1,
			[]string{"add element inet exitward dns_allow_v4 { 192.0.2.10 . 203.0.113.6 timeout 60s }"}},
		{"suffix never matches apex", obs("192.0.2.10", "cdn.example.net", ans("203.0.113.7", 300)), 0, nil},
		{"mandatory domain deny wins over suffix allow", obs("192.0.2.10", "bad.cdn.example.net", ans("203.0.113.8", 300)), 0, nil},
		{"override_allow beats deny, plain allow does not", obs("192.0.2.10", "blocked.example.com", ans("203.0.113.12", 300)), 1,
			[]string{"dns_allow_l4_v4 { 192.0.2.10 . 203.0.113.12 . 6 . 22 timeout 330s }"}},
		{"global udp rule for other host", obs("192.0.2.11", "ntp.example.org", ans("203.0.113.9", 7200)), 1,
			[]string{"dns_allow_l4_v4 { 192.0.2.11 . 203.0.113.9 . 17 . 123 timeout 3600s }"}},
		{"proto-only rule", obs("192.0.2.11", "mq.example.org", ans("203.0.113.13", 100)), 1,
			[]string{"dns_allow_proto_v4 { 192.0.2.11 . 203.0.113.13 . 6 timeout 130s }"}},
		{"temp grant capped to rule lifetime", obs("192.0.2.10", "temp.example.com", ans("203.0.113.10", 3000)), 1,
			[]string{"dns_allow_l4_v4 { 192.0.2.10 . 203.0.113.10 . 6 . 8883 timeout 120s }"}},
		{"expired grant", obs("192.0.2.10", "old.example.com", ans("203.0.113.11", 300)), 0, nil},
		{"ipv6 client and answer", obs("2001:db8:1::10", "api.example.com", ans("2001:db8:abcd::5", 60)), 1,
			[]string{"dns_allow_l4_v6 { 2001:db8:1::10 . 2001:db8:abcd::5 . 6 . 443 timeout 90s }"}},
	}
	for _, tc := range cases {
		_, before := fr.counts()
		r := dnsAllow(t, s, tc.o)
		if r.Applied != tc.applied {
			t.Errorf("%s: applied=%d want %d (%+v)", tc.name, r.Applied, tc.applied, r)
			continue
		}
		_, after := fr.counts()
		if tc.applied == 0 {
			if after != before || r.Rejected != len(tc.o.Answers) {
				t.Errorf("%s: must be rejected without nft: %+v", tc.name, r)
			}
			continue
		}
		got := lastApply(fr)
		for _, w := range tc.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: script missing %q\n%s", tc.name, w, got)
			}
		}
		if !strings.Contains(got, "delete element inet exitward ") {
			t.Errorf("%s: refresh idiom missing\n%s", tc.name, got)
		}
		assertOnlyDNSAllowElements(t, got)
	}

	// Destination guards: private, loopback, link-local, multicast,
	// unspecified, reserved, local_cidrs, gateway, mandatory-deny IP,
	// IPv4-mapped, zoned, family mismatch and garbage are all refused.
	bad := []string{"10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.0.1", "127.0.0.1", "169.254.1.1", "224.0.0.251", "0.0.0.0",
		"240.0.0.1", "255.255.255.255", "192.0.2.50", "192.0.2.1", "198.51.100.7", "::ffff:203.0.113.5", "fe80::1%eth0", "2001:db8:abcd::9",
		"not-an-ip", ""}
	var as []protocol.NFTHelperDNSAnswer
	for _, ip := range bad {
		as = append(as, ans(ip, 300))
	}
	_, before := fr.counts()
	r := dnsAllow(t, s, obs("192.0.2.10", "z.cdn.example.net", as...))
	if r.Applied != 0 || r.Rejected != len(bad) {
		t.Fatalf("unsafe answers must all be rejected: %+v", r)
	}
	v6bad := dnsAllow(t, s, obs("2001:db8:1::10", "z.cdn.example.net", ans("fc00::1", 60), ans("::1", 60), ans("ff02::1", 60), ans("2001:db8:1::99", 60), ans("203.0.113.5", 60)))
	if v6bad.Applied != 0 || v6bad.Rejected != 5 {
		t.Fatalf("unsafe v6 answers must be rejected: %+v", v6bad)
	}
	if bogus := dnsAllow(t, s, obs("not-ip", "api.example.com", ans("203.0.113.5", 1)), obs("192.0.2.10", "bad name!", ans("203.0.113.5", 1))); bogus.Rejected != 2 {
		t.Fatalf("invalid client / qname: %+v", bogus)
	}
	if _, after := fr.counts(); after != before {
		t.Fatal("rejected answers must not touch nft")
	}

	// Re-delivery with an equal or shorter lifetime is deduplicated.
	if r := dnsAllow(t, s, obs("192.0.2.10", "api.example.com", ans("203.0.113.5", 100))); r.Applied != 0 || r.Active == 0 {
		t.Fatalf("shorter refresh must be a no-op: %+v", r)
	}
	if r := dnsAllow(t, s, obs("192.0.2.10", "api.example.com", ans("203.0.113.5", 900))); r.Applied != 1 ||
		!strings.Contains(lastApply(fr), "192.0.2.10 . 203.0.113.5 . 6 . 443 timeout 930s") {
		t.Fatalf("longer refresh must re-add: %+v\n%s", r, lastApply(fr))
	}
	if st := s.Status(); st.DNSAllowActive != 7 {
		t.Fatalf("dns_allow_active = %d, want 7", st.DNSAllowActive)
	}
}

// assertOnlyDNSAllowElements: a dns-allow script only ever adds / deletes
// elements of the dns_allow sets of table inet exitward.
func assertOnlyDNSAllowElements(t *testing.T, script string) {
	t.Helper()
	for _, l := range strings.Split(strings.TrimSpace(script), "\n") {
		if !strings.HasPrefix(l, "add element inet exitward dns_allow_") && !strings.HasPrefix(l, "delete element inet exitward dns_allow_") {
			t.Fatalf("unexpected statement %q", l)
		}
	}
}

func TestDNSAllowRevocationPurgeOnCommit(t *testing.T) {
	k := newTestKey(t)
	s, fr, _ := newTestServer(t, k, enableDNSAllow)
	stageCommit(t, s, makeEnvelope(k, dnsFixture()))
	dnsAllow(t, s,
		obs("192.0.2.10", "api.example.com", ans("203.0.113.5", 300)),
		obs("192.0.2.10", "x.cdn.example.net", ans("203.0.113.6", 600)),
		obs("192.0.2.11", "ntp.example.org", ans("203.0.113.9", 300)))
	if st := s.Status(); st.DNSAllowActive != 3 {
		t.Fatalf("active = %d", st.DNSAllowActive)
	}

	// Revision 2 revokes the exact api.example.com rule and flips srv-b to
	// observe; 100s later the suffix entry is still valid.
	o := dnsFixture()
	o.rev, o.state, o.revSHA = 2, 2, "rev-2"
	o.issued = testNow.Add(100 * time.Second)
	o.hosts[1].Mode = "observe"
	o.rules = o.rules[1:]
	s.SetClock(func() time.Time { return testNow.Add(100 * time.Second) })
	stageCommit(t, s, makeEnvelope(k, o))
	commit := lastApply(fr)
	if !strings.HasPrefix(commit, "table inet exitward\ndelete table inet exitward\n") {
		t.Fatalf("commit must start with the policy ruleset:\n%s", commit)
	}
	wantLines(t, commit, "add element inet exitward dns_allow_v4 { 192.0.2.10 . 203.0.113.6 timeout 530s }")
	rejectLines(t, commit, "203.0.113.5", "192.0.2.11 . 203.0.113.9")
	// Re-injection follows the whole table definition in the same transaction.
	if strings.Index(commit, "add element") < strings.LastIndex(commit, "\n}\n") {
		t.Fatal("re-injection must follow the table definition")
	}
	if st := s.Status(); st.DNSAllowActive != 1 {
		t.Fatalf("revoked entries must be purged: active=%d", st.DNSAllowActive)
	}

	// The DNS-derived lifetime keeps counting: once it has passed, the next
	// commit drops the entry too.
	o.rev, o.state, o.revSHA = 3, 3, "rev-3"
	o.issued = testNow.Add(700 * time.Second)
	s.SetClock(func() time.Time { return testNow.Add(700 * time.Second) })
	stageCommit(t, s, makeEnvelope(k, o))
	rejectLines(t, lastApply(fr), "add element")
	if st := s.Status(); st.DNSAllowActive != 0 {
		t.Fatalf("expired entries must be dropped: active=%d", st.DNSAllowActive)
	}
}

func TestDNSAllowReinjectFailureFallsBackToPolicy(t *testing.T) {
	k := newTestKey(t)
	s, fr, _ := newTestServer(t, k, enableDNSAllow)
	stageCommit(t, s, makeEnvelope(k, dnsFixture()))
	dnsAllow(t, s, obs("192.0.2.10", "x.cdn.example.net", ans("203.0.113.6", 600)))
	o := dnsFixture()
	o.rev, o.state, o.revSHA = 2, 2, "rev-2"
	env := makeEnvelope(k, o)
	st, err := s.Stage(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	fr.mu.Lock()
	fr.applyErr = errFake
	fr.mu.Unlock()
	if _, err := s.Commit(context.Background(), protocol.NFTHelperCommitRequest{StageID: st.StageID, RulesetSHA256: st.RulesetSHA256}); err == nil {
		t.Fatal("commit must fail when nft refuses even the bare policy")
	}
	_, a := fr.counts()
	fr.mu.Lock()
	combined, bare := string(fr.applies[a-2]), string(fr.applies[a-1])
	fr.mu.Unlock()
	if !strings.Contains(combined, "add element") || strings.Contains(bare, "add element") {
		t.Fatalf("fallback must retry the bare policy:\n%s\n---\n%s", combined, bare)
	}
}

func TestDNSAllowMaxElements(t *testing.T) {
	k := newTestKey(t)
	s, _, _ := newTestServer(t, k, func(c *Config) { c.DNSAllow.Enabled = true; c.DNSAllow.MaxElements = 64 })
	stageCommit(t, s, makeEnvelope(k, dnsFixture()))
	var as []protocol.NFTHelperDNSAnswer
	for i := 1; i <= 40; i++ {
		as = append(as, ans(fmt.Sprintf("203.0.113.%d", i), 300))
	}
	r := dnsAllow(t, s, obs("192.0.2.10", "a.cdn.example.net", as...))
	if r.Applied != 40 {
		t.Fatalf("first batch: %+v", r)
	}
	as = as[:0]
	for i := 1; i <= 30; i++ {
		as = append(as, ans(fmt.Sprintf("203.0.114.%d", i), 300))
	}
	r = dnsAllow(t, s, obs("192.0.2.10", "b.cdn.example.net", as...))
	if r.Applied != 24 || r.Rejected != 6 || r.Active != 64 {
		t.Fatalf("set must be bounded by max_elements: %+v", r)
	}
	// Other sets have their own bound.
	if r := dnsAllow(t, s, obs("192.0.2.10", "api.example.com", ans("203.0.113.200", 300))); r.Applied != 1 {
		t.Fatalf("l4 set has room: %+v", r)
	}
}

func TestDNSAllowHTTP(t *testing.T) {
	k := newTestKey(t)
	s, _, _ := newTestServer(t, k, enableDNSAllow)
	stageCommit(t, s, makeEnvelope(k, dnsFixture()))
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	post := func(v any) (*http.Response, []byte) {
		raw, _ := json.Marshal(v)
		resp, err := http.Post(srv.URL+protocol.NFTHelperDNSAllowPath, "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp, buf.Bytes()
	}
	resp, body := post(protocol.NFTHelperDNSAllowRequest{Observations: []protocol.NFTHelperDNSObservation{obs("192.0.2.10", "api.example.com", ans("203.0.113.5", 60))}})
	var out protocol.NFTHelperDNSAllowResponse
	if resp.StatusCode != 200 || json.Unmarshal(body, &out) != nil || out.Applied != 1 {
		t.Fatalf("dns-allow over HTTP: %d %s", resp.StatusCode, body)
	}
	if resp, body := post(map[string]any{"observations": []any{}, "verdict": "allow"}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown fields (agent verdicts) must be refused: %d %s", resp.StatusCode, body)
	}
	many := make([]protocol.NFTHelperDNSObservation, protocol.NFTHelperDNSAllowMaxObservations+1)
	if resp, _ := post(protocol.NFTHelperDNSAllowRequest{Observations: many}); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("observation bound: %d", resp.StatusCode)
	}
	big := obs("192.0.2.10", "api.example.com", make([]protocol.NFTHelperDNSAnswer, protocol.NFTHelperDNSAllowMaxAnswers+1)...)
	if resp, _ := post(protocol.NFTHelperDNSAllowRequest{Observations: []protocol.NFTHelperDNSObservation{big}}); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("answer bound: %d", resp.StatusCode)
	}
}

func TestDNSAllowClearedOnBootstrapFallback(t *testing.T) {
	k := newTestKey(t)
	s, _, _ := newTestServer(t, k, enableDNSAllow)
	stageCommit(t, s, makeEnvelope(k, dnsFixture()))
	dnsAllow(t, s, obs("192.0.2.10", "x.cdn.example.net", ans("203.0.113.6", 600)))
	s.SetClock(func() time.Time { return testNow.Add(2 * time.Hour) })
	s.CheckExpiry(context.Background())
	if st := s.Status(); st.Mode != ModeBootstrap || st.DNSAllowActive != 0 {
		t.Fatalf("bootstrap fallback must drop dynamic entries: %+v", st)
	}
	if r := dnsAllow(t, s, obs("192.0.2.10", "x.cdn.example.net", ans("203.0.113.6", 600))); r.Disabled == "" {
		t.Fatalf("expired policy must disable dns_allow: %+v", r)
	}
}
