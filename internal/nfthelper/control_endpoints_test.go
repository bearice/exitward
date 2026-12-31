package nfthelper

import (
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/protocol"
)

func TestProxyAllowedControlEndpoints(t *testing.T) {
	uid := 990
	cfg := Config{
		NetworkID:     "home",
		LocalCIDRs:    []string{"192.0.2.0/24", "2001:db8:1::/64"},
		GatewayIPs:    []string{"192.0.2.1", "2001:db8:1::1"},
		LANInterfaces: []string{"lan0"},
		WANInterfaces: []string{"wan0"},
		FwmarkValue:   0x00200000,
		FwmarkMask:    0x00200000,
		Proxy: ProxyConfig{
			Enabled:                 true,
			TProxyPort:              15001,
			ProxyUID:                &uid,
			AllowedControlEndpoints: []string{"192.0.2.10:8440", "[2001:db8:1::10]:8440", "192.0.2.10:8440"},
		},
	}
	rc, err := cfg.RenderConfig()
	if err != nil {
		t.Fatalf("RenderConfig: %v", err)
	}
	if len(rc.Proxy.AllowedControlEndpoints) != 2 {
		t.Fatalf("expected 2 deduplicated endpoints, got %v", rc.Proxy.AllowedControlEndpoints)
	}

	b := &protocol.AgentPolicyBundle{
		NetworkID:      "home",
		PolicyRevision: 1,
		Content: protocol.AgentPolicyContent{
			Hosts: []protocol.PolicyHost{
				{ID: "iot-1", Role: "iot", Mode: "enforce_whitelist"},
			},
			AddressBindings: []protocol.PolicyAddressBinding{
				{HostID: "iot-1", IP: "192.0.2.9"},
			},
		},
	}
	rs, err := Render(rc, b, time.Unix(1700000000, 0).UTC())
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	wantV4 := "meta skuid 990 ip daddr 192.0.2.10 tcp dport 8440 accept"
	wantV6 := "meta skuid 990 ip6 daddr 2001:db8:1::10 tcp dport 8440 accept"
	denyV4 := "meta skuid 990 ip daddr @proxy_deny_v4 reject"
	denyV6 := "meta skuid 990 ip6 daddr @proxy_deny_v6 reject"
	text := string(rs.Script)
	iV4, iDenyV4 := strings.Index(text, wantV4), strings.Index(text, denyV4)
	if iV4 < 0 || iDenyV4 < 0 || iV4 >= iDenyV4 {
		t.Fatalf("expected v4 control endpoint accept before proxy_deny_v4:\n%s", text)
	}
	iV6, iDenyV6 := strings.Index(text, wantV6), strings.Index(text, denyV6)
	if iV6 < 0 || iDenyV6 < 0 || iV6 >= iDenyV6 {
		t.Fatalf("expected v6 control endpoint accept before proxy_deny_v6:\n%s", text)
	}

	for _, bad := range []string{"not-an-endpoint", "192.0.2.10:0", "[::ffff:192.0.2.10]:8440", "[fe80::1%eth0]:8440"} {
		badCfg := cfg
		badCfg.Proxy.AllowedControlEndpoints = []string{bad}
		if _, err := badCfg.RenderConfig(); err == nil {
			t.Fatalf("expected error for invalid allowed_control_endpoints %q", bad)
		}
	}
}
