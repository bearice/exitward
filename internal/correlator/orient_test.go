package correlator

import (
	"context"
	"net/netip"
	"testing"

	"github.com/bearice/exitward/internal/protocol"
)

func TestOrientSignal(t *testing.T) {
	e := &Engine{networkCIDRs: map[string][]netip.Prefix{"net-a": {netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:1::/64")}}}
	cases := []struct {
		name string
		net  string
		sig  protocol.ExternalSignal
		want signalOrientation
	}{
		{"response normalized", "net-a",
			protocol.ExternalSignal{SrcIP: "203.0.113.50", SrcPort: 443, DstIP: "192.0.2.21", DstPort: 54321},
			signalOrientation{clientIP: "192.0.2.21", clientPort: 54321, remoteIP: "203.0.113.50", remotePort: 443, responseNormalized: true}},
		{"response IPv6", "net-a",
			protocol.ExternalSignal{SrcIP: "2001:DB8:FFFF::1", SrcPort: 80, DstIP: "2001:db8:1::21", DstPort: 50000},
			signalOrientation{clientIP: "2001:db8:1::21", clientPort: 50000, remoteIP: "2001:db8:ffff::1", remotePort: 80, responseNormalized: true}},
		{"outbound unchanged", "net-a",
			protocol.ExternalSignal{SrcIP: "192.0.2.21", SrcPort: 40000, DstIP: "203.0.113.50", DstPort: 443},
			signalOrientation{clientIP: "192.0.2.21", clientPort: 40000, remoteIP: "203.0.113.50", remotePort: 443}},
		{"legacy agent without src_port keys on port 0", "net-a",
			protocol.ExternalSignal{SrcIP: "203.0.113.50", DstIP: "192.0.2.21", DstPort: 54321},
			signalOrientation{clientIP: "192.0.2.21", clientPort: 54321, remoteIP: "203.0.113.50", remotePort: 0, responseNormalized: true}},
		{"east-west unchanged", "net-a",
			protocol.ExternalSignal{SrcIP: "192.0.2.30", SrcPort: 22, DstIP: "192.0.2.21", DstPort: 50000},
			signalOrientation{clientIP: "192.0.2.30", clientPort: 22, remoteIP: "192.0.2.21", remotePort: 50000}},
		{"no local_cidrs: public -> private fallback", "net-b",
			protocol.ExternalSignal{SrcIP: "203.0.113.50", SrcPort: 443, DstIP: "10.0.0.5", DstPort: 54321},
			signalOrientation{clientIP: "10.0.0.5", clientPort: 54321, remoteIP: "203.0.113.50", remotePort: 443, responseNormalized: true}},
		{"missing IPs unchanged", "net-a",
			protocol.ExternalSignal{DstPort: 443},
			signalOrientation{remotePort: 443}},
	}
	for _, c := range cases {
		if got := e.orientSignal(c.net, &c.sig); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestOriginEvidence(t *testing.T) {
	ev := map[string]any{"signal": "flow_only", "src_ip": "explicit"}
	if got := originEvidence(context.Background(), ev); len(got) != 2 {
		t.Fatalf("no origin must leave evidence as-is: %v", got)
	}
	ctx := withReviewOrigin(context.Background(), reviewOrigin{srcIP: "192.0.2.21", srcPort: 41000, sensorFlowID: "f-1"})
	got := originEvidence(ctx, ev)
	if got["src_ip"] != "explicit" || got["src_port"] != 41000 || got["sensor_flow_id"] != "f-1" || got["signal"] != "flow_only" {
		t.Fatalf("origin evidence: %v", got)
	}
	if _, mutated := ev["src_port"]; mutated {
		t.Fatal("input evidence mutated")
	}
	got = originEvidence(withReviewOrigin(context.Background(), reviewOrigin{srcIP: "192.0.2.21"}), nil)
	if got["src_ip"] != "192.0.2.21" {
		t.Fatalf("nil evidence: %v", got)
	}
	if _, ok := got["src_port"]; ok {
		t.Fatal("src_port 0 must be omitted")
	}
	if _, ok := got["sensor_flow_id"]; ok {
		t.Fatal("empty sensor_flow_id must be omitted")
	}
}
