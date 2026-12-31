package nfthelper

import (
	"math/rand"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/protocol"
)

func renderFixture(k testKey) bundleOpts {
	o := defaultOpts()
	o.hosts = []protocol.PolicyHost{
		{ID: "ws-enforced", Role: "workstation", Mode: "enforce_whitelist"},
		{ID: "iot-observe", Role: "iot", Mode: "observe"},
		{ID: "srv-warn", Role: "server", Mode: "warn"},
	}
	o.addrs = []protocol.PolicyAddressBinding{
		{HostID: "ws-enforced", IP: "192.0.2.10", Source: "static"},
		{HostID: "ws-enforced", IP: "2001:db8:1::10", Source: "neigh"},
		{HostID: "iot-observe", IP: "192.0.2.20", Source: "static"},
		{HostID: "srv-warn", IP: "192.0.2.30", Source: "static"},
	}
	o.cidrs = []protocol.PolicyCIDRBinding{{HostID: "ws-enforced", CIDR: "2001:db8:1:5::/64"}}
	o.rules = []protocol.PolicyRule{
		{ID: "r-deny-global", ScopeType: "global", Action: "deny", MatchType: "ip_cidr", Pattern: "198.51.100.0/24", L4Proto: "any", Kind: "manual"},
		{ID: "r-deny-v6-tcp", ScopeType: "global", Action: "deny", MatchType: "ip_cidr", Pattern: "2001:db8:dead::/48", L4Proto: "tcp", DstPort: 22, Kind: "manual"},
		{ID: "r-allow-https", ScopeType: "host", ScopeID: "ws-enforced", Action: "allow", MatchType: "ip_cidr", Pattern: "203.0.113.0/24", L4Proto: "tcp", DstPort: 443, Kind: "manual"},
		{ID: "r-allow-v6-any", ScopeType: "role", ScopeID: "workstation", Action: "allow", MatchType: "ip_cidr", Pattern: "2001:db8:beef::/48", L4Proto: "any", Kind: "manual"},
		{ID: "r-grant-temp", ScopeType: "host", ScopeID: "ws-enforced", Action: "allow", MatchType: "ip_cidr", Pattern: "203.0.113.77", L4Proto: "udp", DstPort: 0, Kind: "grant_temp", ExpiresAt: testNow.Add(90*time.Second + 500*time.Millisecond).Format(time.RFC3339Nano)},
		{ID: "r-grant-expired", ScopeType: "host", ScopeID: "ws-enforced", Action: "allow", MatchType: "ip_cidr", Pattern: "203.0.113.88", L4Proto: "any", Kind: "grant_temp", ExpiresAt: testNow.Add(-time.Second).Format(time.RFC3339Nano)},
		{ID: "r-allow-domain", ScopeType: "global", Action: "allow", MatchType: "exact_domain", Pattern: "example.com", L4Proto: "any", Kind: "manual"},
		{ID: "r-override", ScopeType: "host", ScopeID: "ws-enforced", Action: "override_allow", MatchType: "ip_cidr", Pattern: "198.51.100.7", L4Proto: "icmp", Kind: "manual"},
	}
	return o
}

func testRenderConfig(t *testing.T, k testKey) RenderConfig {
	t.Helper()
	rc, err := testConfig(t, k).RenderConfig()
	if err != nil {
		t.Fatal(err)
	}
	return rc
}

func mustRender(t *testing.T, rc RenderConfig, b protocol.AgentPolicyBundle) string {
	t.Helper()
	rs, err := Render(rc, &b, testNow)
	if err != nil {
		t.Fatal(err)
	}
	return string(rs.Script)
}

func wantLines(t *testing.T, script string, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if !strings.Contains(script, l) {
			t.Errorf("script missing %q\n%s", l, script)
		}
	}
}

func rejectLines(t *testing.T, script string, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if strings.Contains(script, l) {
			t.Errorf("script must not contain %q", l)
		}
	}
}

// assertOwnsOnlyExitwardTable is the core netfilter-ownership invariant.
func assertOwnsOnlyExitwardTable(t *testing.T, script string) {
	t.Helper()
	if !strings.HasPrefix(script, "table inet exitward\ndelete table inet exitward\ntable inet exitward {\n") {
		t.Fatalf("script must start with the atomic replace preamble:\n%s", script)
	}
	if strings.Contains(script, "flush") {
		t.Fatal("script must never flush (ruleset or otherwise)")
	}
	for _, l := range strings.Split(script, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "table", "delete", "add", "create", "insert", "replace", "destroy", "list", "reset", "rename":
			if l != "table inet exitward" && l != "delete table inet exitward" && l != "table inet exitward {" {
				t.Fatalf("script touches foreign object: %q", l)
			}
		}
	}
}

func TestRenderActiveRuleset(t *testing.T) {
	k := newTestKey(t)
	rc := testRenderConfig(t, k)
	s := mustRender(t, rc, makeBundle(k, renderFixture(k)))
	assertOwnsOnlyExitwardTable(t, s)
	wantLines(t, s,
		"type filter hook forward priority filter - 5; policy accept;",
		// enforced IPv4 + IPv6 (address and CIDR binding)
		"set enforced_v4 {\n\t\ttype ipv4_addr\n\t\tflags interval; auto-merge\n\t\telements = {\n\t\t\t192.0.2.10\n",
		"\t\t\t2001:db8:1::10,\n\t\t\t2001:db8:1:5::/64\n",
		// mandatory denies (interval sets)
		"set deny_v4 {\n\t\ttype ipv4_addr . ipv4_addr\n\t\tflags interval\n\t\telements = {\n\t\t\t192.0.2.10 . 198.51.100.0/24\n",
		"2001:db8:1::10 . 2001:db8:dead::/48 . 6 . 22",
		"2001:db8:1:5::/64 . 2001:db8:dead::/48 . 6 . 22",
		// explicit allows with kernel timeout for temp grants
		"192.0.2.10 . 203.0.113.0/24 . 6 . 443\n",
		"192.0.2.10 . 203.0.113.77 . 17 timeout 91s",
		"2001:db8:1::10 . 2001:db8:beef::/48",
		"flags interval,timeout",
		// override_allow (icmp, IPv4 only)
		"192.0.2.10 . 198.51.100.7 . 1",
		// QUIC / DoT / DoQ / DNS
		"ip saddr @enforced_v4 udp dport 443 reject with icmpx type admin-prohibited",
		"ip6 saddr @enforced_v6 udp dport 443 reject with icmpx type admin-prohibited",
		"ip saddr @enforced_v4 tcp dport 853 reject with tcp reset",
		"ip saddr @enforced_v4 udp dport 853 reject with icmpx type port-unreachable",
		"ip saddr @enforced_v4 tcp dport 53 ip daddr != @gateway_v4 reject with tcp reset",
		"ip6 saddr @enforced_v6 udp dport 53 ip6 daddr != @gateway_v6 reject with icmpx type port-unreachable",
		"set gateway_v4 {\n\t\ttype ipv4_addr\n\t\telements = {\n\t\t\t192.0.2.1\n",
		// precedence: denies drop, allows accept, default reject
		"ip saddr . ip daddr @deny_v4 drop",
		"ip6 saddr . ip6 daddr . meta l4proto . th dport @deny_l4_v6 drop",
		"ip saddr . ip daddr . meta l4proto . th dport @allow_l4_v4 accept",
		"ip saddr @enforced_v4 meta l4proto tcp reject with tcp reset",
		"ip6 saddr @enforced_v6 reject with icmpx type admin-prohibited",
		// established flows are re-evaluated; only reply direction bypasses
		"ct direction reply accept",
		// unknown addresses in strict segments stay fail-closed
		"ip saddr @strict_v4 ip saddr != @known_v4 ip daddr != @local_v4 drop",
	)
	rejectLines(t, s,
		"203.0.113.88",                        // expired grant skipped
		"example.com",                         // domain rules are proxy-enforced, never rendered
		"ws-enforced",                         // host IDs never reach the script
		"tproxy",                              // proxy disabled
		"chain output",                        // proxy disabled
		"ct state established,related accept", // no blanket established bypass
	)
	// Precedence order inside the forward chain.
	order := []string{"udp dport 443 reject", "@override_v4 accept", "@deny_v4 drop", "@allow_v4 accept", "ip saddr @enforced_v4 reject with icmpx"}
	last := -1
	for _, o := range order {
		i := strings.Index(s, o)
		if i <= last {
			t.Fatalf("rule %q out of precedence order", o)
		}
		last = i
	}
}

func TestRenderObserveWarnUntouchedUnlessAllModes(t *testing.T) {
	k := newTestKey(t)
	rc := testRenderConfig(t, k)
	b := makeBundle(k, renderFixture(k))
	s := mustRender(t, rc, b)
	enforcedBlock := s[strings.Index(s, "set enforced_v4"):strings.Index(s, "set known_v4")]
	denyBlock := s[strings.Index(s, "set deny_v4 "):strings.Index(s, "set deny_proto_v4")]
	for _, ip := range []string{"192.0.2.20", "192.0.2.30"} {
		if strings.Contains(enforcedBlock, ip) || strings.Contains(denyBlock, ip) {
			t.Fatalf("observe/warn host %s must be untouched by default", ip)
		}
	}
	if !strings.Contains(s, "set known_v4") || !strings.Contains(s[strings.Index(s, "set known_v4"):], "192.0.2.20") {
		t.Fatal("observe hosts must still be known (not unknown strict addresses)")
	}
	rc.EnforceMandatoryDeniesAllModes = true
	s = mustRender(t, rc, b)
	denyBlock = s[strings.Index(s, "set deny_v4 "):strings.Index(s, "set deny_proto_v4")]
	wantLines(t, denyBlock, "192.0.2.20 . 198.51.100.0/24", "192.0.2.30 . 198.51.100.0/24")
	// Still no default-deny for observe hosts.
	enforcedBlock = s[strings.Index(s, "set enforced_v4"):strings.Index(s, "set known_v4")]
	if strings.Contains(enforcedBlock, "192.0.2.20") {
		t.Fatal("all-modes denies must not enforce the whitelist on observe hosts")
	}
}

func TestRenderDeterministic(t *testing.T) {
	k := newTestKey(t)
	rc := testRenderConfig(t, k)
	o := renderFixture(k)
	first, err := Render(rc, ptr(makeBundle(k, o)), testNow)
	if err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 20; i++ {
		o2 := o
		o2.hosts = append([]protocol.PolicyHost(nil), o.hosts...)
		o2.addrs = append([]protocol.PolicyAddressBinding(nil), o.addrs...)
		o2.rules = append([]protocol.PolicyRule(nil), o.rules...)
		r.Shuffle(len(o2.hosts), func(a, b int) { o2.hosts[a], o2.hosts[b] = o2.hosts[b], o2.hosts[a] })
		r.Shuffle(len(o2.addrs), func(a, b int) { o2.addrs[a], o2.addrs[b] = o2.addrs[b], o2.addrs[a] })
		r.Shuffle(len(o2.rules), func(a, b int) { o2.rules[a], o2.rules[b] = o2.rules[b], o2.rules[a] })
		rs, err := Render(rc, ptr(makeBundle(k, o2)), testNow)
		if err != nil {
			t.Fatal(err)
		}
		if rs.SHA256 != first.SHA256 {
			t.Fatalf("render not deterministic:\n%s\n---\n%s", first.Script, rs.Script)
		}
	}
	if len(first.SHA256) != 64 || first.Mode != ModeActive {
		t.Fatalf("bad ruleset metadata %+v", first)
	}
}

func ptr[T any](v T) *T { return &v }

func TestRenderProxyChains(t *testing.T) {
	k := newTestKey(t)
	cfg := testConfig(t, k)
	cfg.FwmarkValue, cfg.FwmarkMask = 0x100, 0xff00
	cfg.Proxy = ProxyConfig{Enabled: true, TProxyPort: 15001, ProxyUID: intp(991), EnableHTTP80: true}
	rc, err := cfg.RenderConfig()
	if err != nil {
		t.Fatal(err)
	}
	s := mustRender(t, rc, makeBundle(k, renderFixture(k)))
	assertOwnsOnlyExitwardTable(t, s)
	mark := "meta mark set meta mark & 0xffff00ff | 0x00000100"
	wantLines(t, s,
		"type filter hook prerouting priority mangle; policy accept;",
		"iifname != @lan_ifaces return",
		"ip saddr @tproxy_v4 meta l4proto tcp socket transparent 1 "+mark+" accept",
		"ip saddr @tproxy_v4 tcp dport 443 "+mark+" tproxy ip to 127.0.0.1:15001 accept",
		"ip6 saddr @tproxy_v6 tcp dport 443 "+mark+" tproxy ip6 to [::1]:15001 accept",
		"ip saddr @tproxy_v4 tcp dport 80 "+mark+" tproxy ip to 127.0.0.1:15001 accept",
		"ip saddr . ip daddr @deny_v4 return",
		"tcp dport 15001 meta mark & 0x0000ff00 != 0x00000100 drop",
		"type filter hook output priority filter - 5; policy accept;",
		"meta skuid 991 ip daddr @proxy_deny_v4 reject with icmpx type admin-prohibited",
		"meta skuid 991 meta l4proto { tcp, udp } th dport 53 ip daddr @gateway_v4 accept",
		"set proxy_deny_v4 {\n\t\ttype ipv4_addr\n\t\tflags interval; auto-merge\n\t\telements = {\n\t\t\t192.0.2.0/24,\n\t\t\t198.51.100.0/24\n",
		"2001:db8:dead::/48",
	)
	// Every mark write in the script must be the masked form.
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, "mark set") && !strings.Contains(l, mark) {
			t.Fatalf("unmasked mark write: %q", l)
		}
	}
	// Output chain: replies on connections opened *to* the agent (its own
	// listeners such as dnstap, and TPROXY client flows) must be accepted
	// before the SSRF reject, in both families, or SYN-ACKs to LAN
	// clients get rejected. The reply accept must stay scoped to the proxy
	// uid and must not use ct state (established would also cover flows
	// the agent originated).
	outStart := strings.Index(s, "chain output {")
	if outStart < 0 {
		t.Fatal("missing output chain")
	}
	out := s[outStart:]
	out = out[:strings.Index(out, "\n\t}")]
	replyAccept := "meta skuid 991 ct direction reply accept"
	iReply := strings.Index(out, replyAccept)
	if iReply < 0 {
		t.Fatalf("output chain lacks %q:\n%s", replyAccept, out)
	}
	for _, deny := range []string{
		"meta skuid 991 ip daddr @proxy_deny_v4 reject",
		"meta skuid 991 ip6 daddr @proxy_deny_v6 reject",
	} {
		if i := strings.Index(out, deny); i < 0 || i < iReply {
			t.Fatalf("reply accept must precede %q:\n%s", deny, out)
		}
	}
	if strings.Contains(out, "ct state") {
		t.Fatalf("output chain must not accept by ct state:\n%s", out)
	}

	// Deny/local returns must precede interception.
	if strings.Index(s, "@deny_v4 return") > strings.Index(s, "tproxy ip to") {
		t.Fatal("denied destinations must never be intercepted")
	}
	cfg.Proxy.EnableHTTP80 = false
	rc, _ = cfg.RenderConfig()
	s = mustRender(t, rc, makeBundle(k, renderFixture(k)))
	rejectLines(t, s, "tcp dport 80 ")

	// Phase 3D: a dedicated HTTP/1.x proxy port receives TCP/80 and gets
	// its own direct-access guard; TLS stays on tproxy_port.
	cfg.Proxy.HTTPTProxyPort = 15080
	if _, err := cfg.RenderConfig(); err == nil {
		t.Fatal("http_tproxy_port without enable_http80 must fail")
	}
	cfg.Proxy.EnableHTTP80 = true
	rc, err = cfg.RenderConfig()
	if err != nil {
		t.Fatal(err)
	}
	s = mustRender(t, rc, makeBundle(k, renderFixture(k)))
	wantLines(t, s,
		"ip saddr @tproxy_v4 tcp dport 80 "+mark+" tproxy ip to 127.0.0.1:15080 accept",
		"ip6 saddr @tproxy_v6 tcp dport 80 "+mark+" tproxy ip6 to [::1]:15080 accept",
		"ip saddr @tproxy_v4 tcp dport 443 "+mark+" tproxy ip to 127.0.0.1:15001 accept",
		"tcp dport 15001 meta mark & 0x0000ff00 != 0x00000100 drop",
		"tcp dport 15080 meta mark & 0x0000ff00 != 0x00000100 drop",
	)
	rejectLines(t, s, "tcp dport 80 "+mark+" tproxy ip to 127.0.0.1:15001")
}

func TestRenderStrictBootstrap(t *testing.T) {
	k := newTestKey(t)
	rc := testRenderConfig(t, k)
	rs, err := Render(rc, nil, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if rs.Mode != ModeBootstrap || rs.SHA256 != RenderBootstrap(rc).SHA256 {
		t.Fatal("nil bundle must render the bootstrap guard")
	}
	s := string(rs.Script)
	assertOwnsOnlyExitwardTable(t, s)
	wantLines(t, s,
		"set strict_v4 {\n\t\ttype ipv4_addr\n\t\tflags interval; auto-merge\n\t\telements = {\n\t\t\t192.0.2.128/25\n",
		"ip saddr @strict_v4 meta l4proto { tcp, udp } th dport 53 ip daddr @gateway_v4 accept",
		"ip saddr @strict_v4 ip daddr @local_v4 oifname != @wan_ifaces accept",
		"ip saddr @strict_v4 drop",
		"ip6 saddr @strict_v6 drop",
	)
	rejectLines(t, s, "enforced_", "allow_", "tproxy")
	if strings.Index(s, "ip saddr @strict_v4 drop") < strings.Index(s, "ip saddr @strict_v4 ip daddr @local_v4") {
		t.Fatal("strict drop must follow the narrow local exceptions")
	}
}

func TestRenderRejectsInjection(t *testing.T) {
	k := newTestKey(t)
	rc := testRenderConfig(t, k)
	base := renderFixture(k)
	cases := map[string]func(o *bundleOpts){
		"host id":        func(o *bundleOpts) { o.hosts[0].ID = "x\"; flush ruleset" },
		"host role":      func(o *bundleOpts) { o.hosts[0].Role = "work station" },
		"host mode":      func(o *bundleOpts) { o.hosts[0].Mode = "enforce" },
		"duplicate host": func(o *bundleOpts) { o.hosts = append(o.hosts, o.hosts[0]) },
		"binding ip":     func(o *bundleOpts) { o.addrs[0].IP = "192.0.2.10 } ; flush ruleset ; {" },
		"zoned ip":       func(o *bundleOpts) { o.addrs[0].IP = "fe80::1%lan0" },
		"mapped ip":      func(o *bundleOpts) { o.addrs[0].IP = "::ffff:192.0.2.10" },
		"cidr binding":   func(o *bundleOpts) { o.cidrs[0].CIDR = "2001:db8::/129" },
		"pattern":        func(o *bundleOpts) { o.rules[2].Pattern = "203.0.113.0/24\ntable ip nat {}" },
		"proto":          func(o *bundleOpts) { o.rules[2].L4Proto = "tcp } accept" },
		"port high":      func(o *bundleOpts) { o.rules[2].DstPort = 65536 },
		"port negative":  func(o *bundleOpts) { o.rules[2].DstPort = -1 },
		"scope type":     func(o *bundleOpts) { o.rules[2].ScopeType = "everyone" },
		"scope role":     func(o *bundleOpts) { o.rules[3].ScopeID = "workstation;" },
		"action":         func(o *bundleOpts) { o.rules[2].Action = "accept" },
		"match type":     func(o *bundleOpts) { o.rules[2].MatchType = "raw" },
		"expires":        func(o *bundleOpts) { o.rules[4].ExpiresAt = "tomorrow" },
		"deny pattern":   func(o *bundleOpts) { o.rules[0].Pattern = "198.51.100.0/24 drop" },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			o := base
			o.hosts = append([]protocol.PolicyHost(nil), base.hosts...)
			o.addrs = append([]protocol.PolicyAddressBinding(nil), base.addrs...)
			o.cidrs = append([]protocol.PolicyCIDRBinding(nil), base.cidrs...)
			o.rules = append([]protocol.PolicyRule(nil), base.rules...)
			mut(&o)
			b := makeBundle(k, o)
			if rs, err := Render(rc, &b, testNow); err == nil {
				t.Fatalf("expected rejection, rendered:\n%s", rs.Script)
			}
		})
	}
}

func TestRenderElementLimit(t *testing.T) {
	k := newTestKey(t)
	rc := testRenderConfig(t, k)
	o := defaultOpts()
	o.hosts = []protocol.PolicyHost{{ID: "big", Role: "server", Mode: "enforce_whitelist"}}
	// 600 sources x 600 destinations > MaxSetElements
	for i := 0; i < 600; i++ {
		o.addrs = append(o.addrs, protocol.PolicyAddressBinding{HostID: "big", IP: "10.1." + itoa(i/256) + "." + itoa(i%256)})
		o.rules = append(o.rules, protocol.PolicyRule{ID: "d" + itoa(1000+i), ScopeType: "global", Action: "deny", MatchType: "ip_cidr", Pattern: "10.2." + itoa(i/256) + "." + itoa(i%256), L4Proto: "any"})
	}
	b := makeBundle(k, o)
	if _, err := Render(rc, &b, testNow); err == nil || !strings.Contains(err.Error(), "element limit") {
		t.Fatalf("expected element limit error, got %v", err)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

// TestRenderLayeredTProxySplit: @enforced_* holds every enforce_whitelist
// host while @tproxy_* holds only those that additionally pass through
// TPROXY (l7_inspect tls_sni, or "" with proxy.default_inspect); prerouting
// interception keys off @tproxy_* so l7_inspect "none" hosts are enforced
// purely in chain forward.
func TestRenderLayeredTProxySplit(t *testing.T) {
	k := newTestKey(t)
	o := defaultOpts()
	o.hosts = []protocol.PolicyHost{
		{ID: "ws-inherit", Role: "workstation", Mode: "enforce_whitelist"},
		{ID: "ws-none", Role: "workstation", Mode: "enforce_whitelist", L7Inspect: "none"},
		{ID: "ws-sni", Role: "workstation", Mode: "enforce_whitelist", L7Inspect: "tls_sni"},
		{ID: "iot-sni", Role: "iot", Mode: "observe", L7Inspect: "tls_sni"},
	}
	o.addrs = []protocol.PolicyAddressBinding{
		{HostID: "ws-inherit", IP: "192.0.2.10", Source: "static"},
		{HostID: "ws-none", IP: "192.0.2.11", Source: "static"},
		{HostID: "ws-sni", IP: "192.0.2.12", Source: "static"},
		{HostID: "ws-sni", IP: "2001:db8:1::12", Source: "static"},
		{HostID: "iot-sni", IP: "192.0.2.13", Source: "static"},
	}
	cfg := testConfig(t, k)
	cfg.FwmarkValue, cfg.FwmarkMask = 0x100, 0xff00
	cfg.Proxy = ProxyConfig{Enabled: true, TProxyPort: 15001, ProxyUID: intp(991)}
	rc, err := cfg.RenderConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !rc.Proxy.DefaultInspect {
		t.Fatal("proxy.default_inspect must default to true")
	}
	set := func(name string, elems ...string) string {
		return "set " + name + " {\n\t\ttype ipv4_addr\n\t\tflags interval; auto-merge\n\t\telements = {\n\t\t\t" + strings.Join(elems, ",\n\t\t\t") + "\n\t\t}\n"
	}
	s := mustRender(t, rc, makeBundle(k, o))
	wantLines(t, s,
		set("enforced_v4", "192.0.2.10", "192.0.2.11", "192.0.2.12"),
		set("tproxy_v4", "192.0.2.10", "192.0.2.12"),
		"set tproxy_v6 {\n\t\ttype ipv6_addr\n\t\tflags interval; auto-merge\n\t\telements = {\n\t\t\t2001:db8:1::12\n",
		"ip saddr @tproxy_v4 meta l4proto tcp socket transparent 1",
		"ip saddr @tproxy_v4 tcp dport 443 ",
		"ip6 saddr @tproxy_v6 tcp dport 443 ",
		// Forward enforcement still covers every enforced host.
		"ip saddr @enforced_v4 meta l4proto tcp reject with tcp reset",
	)
	rejectLines(t, s, "ip saddr @enforced_v4 tcp dport 443", "ip saddr @enforced_v4 meta l4proto tcp socket", "dns_allow")

	f := false
	cfg.Proxy.DefaultInspect = &f
	rc, _ = cfg.RenderConfig()
	s = mustRender(t, rc, makeBundle(k, o))
	wantLines(t, s, set("enforced_v4", "192.0.2.10", "192.0.2.11", "192.0.2.12"), set("tproxy_v4", "192.0.2.12"))

	// Proxy disabled: no TPROXY sets or chains at all.
	cfg.Proxy = ProxyConfig{}
	rc, _ = cfg.RenderConfig()
	s = mustRender(t, rc, makeBundle(k, o))
	rejectLines(t, s, "tproxy", "chain prerouting")

	o.hosts[0].L7Inspect = "sni"
	if _, err := Render(rc, ptr(makeBundle(k, o)), testNow); err == nil || !strings.Contains(err.Error(), "l7_inspect") {
		t.Fatalf("invalid l7_inspect must be refused: %v", err)
	}
}

// TestRenderDNSAllowSets: dns_allow emits six empty timeout sets and the
// forward accepts after every deny / override / static allow and before the
// default reject; prerouting never returns on them so TPROXY hosts still get
// the L7 check.
func TestRenderDNSAllowSets(t *testing.T) {
	k := newTestKey(t)
	cfg := testConfig(t, k)
	cfg.FwmarkValue, cfg.FwmarkMask = 0x100, 0xff00
	cfg.Proxy = ProxyConfig{Enabled: true, TProxyPort: 15001, ProxyUID: intp(991)}
	cfg.DNSAllow = DNSAllowConfig{Enabled: true, MaxElements: 2048}
	rc, err := cfg.RenderConfig()
	if err != nil {
		t.Fatal(err)
	}
	s := mustRender(t, rc, makeBundle(k, renderFixture(k)))
	assertOwnsOnlyExitwardTable(t, s)
	wantLines(t, s,
		"set dns_allow_v4 {\n\t\ttype ipv4_addr . ipv4_addr\n\t\tflags timeout\n\t\tsize 2048\n\t}\n",
		"set dns_allow_proto_v4 {\n\t\ttype ipv4_addr . ipv4_addr . inet_proto\n\t\tflags timeout\n\t\tsize 2048\n\t}\n",
		"set dns_allow_l4_v4 {\n\t\ttype ipv4_addr . ipv4_addr . inet_proto . inet_service\n\t\tflags timeout\n\t\tsize 2048\n\t}\n",
		"set dns_allow_v6 {\n\t\ttype ipv6_addr . ipv6_addr\n\t\tflags timeout\n\t\tsize 2048\n\t}\n",
		"set dns_allow_proto_v6 {\n\t\ttype ipv6_addr . ipv6_addr . inet_proto\n",
		"set dns_allow_l4_v6 {\n\t\ttype ipv6_addr . ipv6_addr . inet_proto . inet_service\n",
		"ip saddr . ip daddr @dns_allow_v4 accept",
		"ip saddr . ip daddr . meta l4proto @dns_allow_proto_v4 accept",
		"ip saddr . ip daddr . meta l4proto . th dport @dns_allow_l4_v4 accept",
		"ip6 saddr . ip6 daddr @dns_allow_v6 accept",
		"ip6 saddr . ip6 daddr . meta l4proto @dns_allow_proto_v6 accept",
		"ip6 saddr . ip6 daddr . meta l4proto . th dport @dns_allow_l4_v6 accept",
	)
	fwd := s[strings.Index(s, "chain forward {"):strings.Index(s, "chain prerouting {")]
	pos := func(l string) int {
		i := strings.Index(fwd, l)
		if i < 0 {
			t.Fatalf("forward missing %q", l)
		}
		return i
	}
	dns := pos("ip saddr . ip daddr @dns_allow_v4 accept")
	for _, before := range []string{"@deny_v4 drop", "@deny_l4_v4 drop", "@override_v4 accept", "@allow_l4_v4 accept", "ip saddr @enforced_v4 udp dport 443 reject"} {
		if pos(before) > dns {
			t.Errorf("%q must precede the dns_allow accept", before)
		}
	}
	if pos("ip saddr @enforced_v4 meta l4proto tcp reject with tcp reset") < pos("@dns_allow_l4_v4 accept") {
		t.Error("dns_allow accepts must precede the default reject")
	}
	pre := s[strings.Index(s, "chain prerouting {"):]
	rejectLines(t, pre, "dns_allow")

	// Disabled (default): nothing dns_allow-related is rendered.
	cfg.DNSAllow = DNSAllowConfig{}
	rc, _ = cfg.RenderConfig()
	rejectLines(t, mustRender(t, rc, makeBundle(k, renderFixture(k))), "dns_allow")
}
