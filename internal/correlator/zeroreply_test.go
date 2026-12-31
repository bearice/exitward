package correlator

import (
	"testing"

	"github.com/bearice/exitward/internal/protocol"
)

func TestIsRejectedTCPProbe(t *testing.T) {
	cases := []struct {
		name string
		fl   protocol.FlowSummary
		want bool
	}{
		{"instant unanswered SYN", protocol.FlowSummary{L4Proto: "tcp", BytesOut: 60}, true},
		{"single RST reply", protocol.FlowSummary{L4Proto: "tcp", BytesOut: 300, BytesIn: 60}, true},
		{"answered exchange", protocol.FlowSummary{L4Proto: "tcp", BytesOut: 300, BytesIn: 900}, false},
		{"RST reply but long-lived", protocol.FlowSummary{L4Proto: "tcp", BytesOut: 300, BytesIn: 60, DurationSec: 5}, false},
		// LG webOS TV: SYN retries to an unreachable endpoint time out after ~28s.
		{"timed-out SYN retries", protocol.FlowSummary{L4Proto: "TCP", BytesOut: 276, DurationSec: 28}, true},
		{"timed-out SYN retries, full schedule", protocol.FlowSummary{L4Proto: "tcp", BytesOut: 560, DurationSec: 127}, true},
		{"data without reply (asymmetric)", protocol.FlowSummary{L4Proto: "tcp", BytesOut: 10971, DurationSec: 42}, false},
		{"data without reply, instant", protocol.FlowSummary{L4Proto: "tcp", BytesOut: 1614}, false},
		{"just over SYN budget", protocol.FlowSummary{L4Proto: "tcp", BytesOut: maxUnansweredSYNBytes + 1, DurationSec: 60}, false},
		{"conntrack SYN-sized packets", protocol.FlowSummary{L4Proto: "tcp", BytesOut: 300, PacketsOut: 5, DurationSec: 15, TCPState: "SYN_SENT"}, true},
		{"conntrack payload-sized packets", protocol.FlowSummary{L4Proto: "tcp", BytesOut: 600, PacketsOut: 2, DurationSec: 15}, false},
		{"conntrack past handshake", protocol.FlowSummary{L4Proto: "tcp", BytesOut: 120, PacketsOut: 2, TCPState: "ESTABLISHED", DurationSec: 30}, false},
		{"reply packets without bytes", protocol.FlowSummary{L4Proto: "tcp", BytesOut: 120, PacketsIn: 1, DurationSec: 30}, false},
		{"udp is never a TCP probe", protocol.FlowSummary{L4Proto: "udp", BytesOut: 60}, false},
	}
	for _, c := range cases {
		if got := isRejectedTCPProbe(c.fl); got != c.want {
			t.Errorf("%s: isRejectedTCPProbe(%+v) = %v, want %v", c.name, c.fl, got, c.want)
		}
	}
}
