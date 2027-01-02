package dyntriage

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/bearice/exitward/internal/store"
)

func TestNormalizeDstCIDRs(t *testing.T) {
	got, err := NormalizeDstCIDRs([]string{" 203.0.113.9/24 ", "2001:db8::1/32", "198.51.100.7/32", "203.0.113.0/24", "198.18.7.9/15"})
	if err != nil {
		t.Fatal(err)
	}
	if want := "198.18.0.0/15,198.51.100.7/32,203.0.113.0/24,2001:db8::/32"; strings.Join(got, ",") != want {
		t.Fatalf("canonical dst_cidrs = %v, want %s", got, want)
	}
	if got, err := NormalizeDstCIDRs(nil); err != nil || len(got) != 0 {
		t.Fatalf("empty dst_cidrs: %v %v", got, err)
	}
	tooMany := make([]string, maxCIDRsPerFilter+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("198.51.100.%d/32", i)
	}
	for _, bad := range [][]string{
		{"not-a-cidr"},
		{"198.51.100.7"},            // bare IP, no prefix length
		{"198.51.100.0/33"},         // out-of-range length
		{"0.0.0.0/0"},               // match-all
		{"::/0"},                    // match-all
		{"::ffff:198.51.100.7/128"}, // IPv4-mapped
		{"fe80::1%eth0/64"},         // zone
		{""},
		tooMany,
	} {
		if _, err := NormalizeDstCIDRs(bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("dst_cidrs %v: want ErrInvalid, got %v", bad, err)
		}
	}
}

func TestNormalizeExemptionDstCIDRsStillRequiresPorts(t *testing.T) {
	sp := ExemptionSpec{ScopeType: "host", ScopeID: "ws-1", Proto: "tcp", DstCIDRs: []string{"203.0.113.9/32"}}
	if err := NormalizeExemption(&sp, "net-a"); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "must specify") {
		t.Fatalf("dst_cidrs without ports must be rejected: %v", err)
	}
	sp.DstPorts = []int{443}
	sp.DstCIDRs = []string{"203.0.113.9/24"}
	if err := NormalizeExemption(&sp, "net-a"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(sp.DstCIDRs, ",") != "203.0.113.0/24" {
		t.Fatalf("dst_cidrs not canonicalized: %v", sp.DstCIDRs)
	}
	sp.DstCIDRs = []string{"203.0.113.9/24", "bogus"}
	if err := NormalizeExemption(&sp, "net-a"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("malformed dst_cidrs accepted: %v", err)
	}
}

func TestExemptionDstCIDRMatching(t *testing.T) {
	host := &store.HostRecord{ID: "ws-1", NetworkID: "net-a", Role: "workstation"}
	recs := []store.FlowExemptionRecord{{ID: "ex-1", NetworkID: "net-a", ScopeType: "host", ScopeID: "ws-1", Proto: "tcp",
		DstPorts: []int{443}, DstCIDRs: []string{"203.0.113.0/24", "2001:db8:5::/48"}, SkipBaseline: true}}
	rules := CompileRecords(recs)
	if len(rules) != 1 || len(rules[0].DstPrefixes) != 2 {
		t.Fatalf("compiled: %+v", rules)
	}
	for _, tc := range []struct {
		ip    string
		port  int
		proto string
		want  bool
	}{
		{"203.0.113.9", 443, "tcp", true},
		{"::ffff:203.0.113.9", 443, "tcp", true}, // IPv4-mapped flow address is unmapped
		{"2001:db8:5:1::7", 443, "tcp", true},
		{"203.0.114.9", 443, "tcp", false},  // outside every prefix
		{"203.0.113.9", 8443, "tcp", false}, // port still enforced
		{"203.0.113.9", 443, "udp", false},  // proto still enforced
		{"", 443, "tcp", false},             // unknown destination never matches a dst_cidrs exemption
	} {
		var addr netip.Addr
		if tc.ip != "" {
			addr = netip.MustParseAddr(tc.ip)
		}
		if _, got := FirstMatch(rules, "net-a", host, tc.proto, addr, 40000, tc.port); got != tc.want {
			t.Fatalf("match %s %s/%d = %v, want %v", tc.ip, tc.proto, tc.port, got, tc.want)
		}
	}
	// Empty dst_cidrs keeps the pre-0013 meaning: any destination IP,
	// including an unknown one.
	anyIP := CompileRecords([]store.FlowExemptionRecord{{ID: "ex-2", NetworkID: "net-a", ScopeType: "host", ScopeID: "ws-1", Proto: "tcp", DstPorts: []int{443}}})
	for _, addr := range []netip.Addr{{}, netip.MustParseAddr("198.51.100.1")} {
		if _, ok := FirstMatch(anyIP, "net-a", host, "tcp", addr, 1, 443); !ok {
			t.Fatalf("exemption without dst_cidrs must match %v", addr)
		}
	}
	// A malformed stored dst_cidrs row is dropped, never widened to any IP.
	bad := CompileRecords([]store.FlowExemptionRecord{{ID: "ex-3", NetworkID: "net-a", ScopeType: "host", ScopeID: "ws-1", Proto: "tcp",
		DstPorts: []int{443}, DstCIDRs: []string{"garbage"}}})
	if len(bad) != 0 {
		t.Fatalf("malformed dst_cidrs row compiled: %+v", bad)
	}
}

func TestNormalizeDstDomains(t *testing.T) {
	got, err := NormalizeDstDomains([]string{" *.Discord.GG. ", "discord.gg", "*.discord.gg", "api.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if want := "*.discord.gg,api.example.com,discord.gg"; strings.Join(got, ",") != want {
		t.Fatalf("canonical dst_domains = %v, want %s", got, want)
	}
	if got, err := NormalizeDstDomains(nil); err != nil || len(got) != 0 {
		t.Fatalf("empty dst_domains: %v %v", got, err)
	}
	tooMany := make([]string, maxDomainsPerExemption+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("d%d.example.com", i)
	}
	for _, bad := range [][]string{
		{""},
		{"not a domain"},
		{"https://discord.gg"},
		{"*.com"},
		{"*.co.uk"},
		{"*.*.discord.gg"},
		{"*."},
		tooMany,
	} {
		if _, err := NormalizeDstDomains(bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("dst_domains %v: want ErrInvalid, got %v", bad, err)
		}
	}
}

func TestNormalizeExemptionDstDomainsStillRequiresPorts(t *testing.T) {
	sp := ExemptionSpec{ScopeType: "host", ScopeID: "ws-1", Proto: "tcp", DstDomains: []string{"*.discord.gg"}}
	if err := NormalizeExemption(&sp, "net-a"); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "must specify") {
		t.Fatalf("dst_domains without ports must be rejected: %v", err)
	}
	sp.DstPorts = []int{443}
	if err := NormalizeExemption(&sp, "net-a"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(sp.DstDomains, ",") != "*.discord.gg" {
		t.Fatalf("dst_domains not canonicalized: %v", sp.DstDomains)
	}
}

func TestExemptionDstDomainMatching(t *testing.T) {
	host := &store.HostRecord{ID: "gina", NetworkID: "net-a", Role: "server"}
	other := &store.HostRecord{ID: "ws-1", NetworkID: "net-a", Role: "workstation"}
	rules := CompileRecords([]store.FlowExemptionRecord{{
		ID: "ex-dom", NetworkID: "net-a", ScopeType: "host", ScopeID: "gina", Proto: "tcp",
		DstPorts: []int{443}, DstDomains: []string{"*.discord.gg"}, SkipBaseline: true,
	}})
	if len(rules) != 1 || strings.Join(rules[0].DstDomains, ",") != "*.discord.gg" {
		t.Fatalf("compiled: %+v", rules)
	}
	ip := netip.MustParseAddr("162.159.133.234")
	// A name-scoped exemption must NEVER match on address alone.
	if _, ok := FirstMatch(rules, "net-a", host, "tcp", ip, 40000, 443); ok {
		t.Fatal("dst_domains exemption must not match without a verified name")
	}
	// Candidate filtering still enforces host, proto and port.
	if c := NameCandidates(rules, "net-a", host, "tcp", ip, 40000, 443); len(c) != 1 {
		t.Fatalf("expected 1 candidate, got %d", len(c))
	}
	for _, tc := range []struct {
		name  string
		h     *store.HostRecord
		proto string
		port  int
	}{
		{"wrong host", other, "tcp", 443},
		{"wrong proto", host, "udp", 443},
		{"wrong port", host, "tcp", 8443},
	} {
		if c := NameCandidates(rules, "net-a", tc.h, tc.proto, ip, 40000, tc.port); len(c) != 0 {
			t.Fatalf("%s: expected 0 candidates, got %d", tc.name, len(c))
		}
	}
	// MatchesName enforces strict DNS label boundaries; *.discord.gg is subdomains only.
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"gateway-us-east1-d.discord.gg", true},
		{"a.b.discord.gg", true},
		{"discord.gg", false},
		{"evil-discord.gg", false},
		{"discord.com", false},
	} {
		if got := rules[0].MatchesName(tc.name); got != tc.want {
			t.Fatalf("MatchesName(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
	// A malformed stored dst_domains row is dropped, never widened to match-any-name.
	bad := CompileRecords([]store.FlowExemptionRecord{{
		ID: "ex-bad", NetworkID: "net-a", ScopeType: "host", ScopeID: "gina", Proto: "tcp",
		DstPorts: []int{443}, DstDomains: []string{"*.com"},
	}})
	if len(bad) != 0 {
		t.Fatalf("malformed dst_domains row compiled: %+v", bad)
	}
}
