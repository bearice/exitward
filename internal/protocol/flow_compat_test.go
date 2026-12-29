package protocol

import (
	"encoding/json"
	"testing"
	"time"
)

// TestFlowSummaryWireCompat pins the pre-conntrack FlowSummary JSON encoding:
// the optional conntrack fields are omitempty, so flows that leave them unset
// (e.g. Suricata EVE) keep a byte-identical encoding and payload_sha256.
func TestFlowSummaryWireCompat(t *testing.T) {
	ts := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	events := []TelemetryEvent{{
		Kind:             EventKindFlowSummary,
		EventID:          "e1",
		SensorInstanceID: "s1",
		SensorFlowID:     "42",
		ObservedAt:       ts,
		Flow: &FlowSummary{
			SrcIP: "192.0.2.10", SrcPort: 50000, DstIP: "198.51.100.7", DstPort: 443, L4Proto: "tcp",
			AppProto: "tls", BytesOut: 100, BytesIn: 200, DurationSec: 3,
			StartedAt: ts, EndedAt: ts.Add(3 * time.Second), State: "closed",
		},
	}}
	raw, err := json.Marshal(events[0].Flow)
	if err != nil {
		t.Fatal(err)
	}
	const wantFlow = `{"src_ip":"192.0.2.10","src_port":50000,"dst_ip":"198.51.100.7","dst_port":443,"l4_proto":"tcp","app_proto":"tls","bytes_out":100,"bytes_in":200,"duration_sec":3,"started_at":"2026-01-01T00:00:00Z","ended_at":"2026-01-01T00:00:03Z","state":"closed"}`
	if string(raw) != wantFlow {
		t.Fatalf("FlowSummary wire format changed:\n got %s\nwant %s", raw, wantFlow)
	}
	h, err := ComputeEventsHash(events)
	if err != nil {
		t.Fatal(err)
	}
	const wantHash = "89f239ef0411cac53e8e772e7f7f540b745f7e4fc706c0bb093f6016f6332e55"
	if h != wantHash {
		t.Fatalf("events hash changed: %s", h)
	}

	// Populated optional fields are encoded and survive a decode/re-encode.
	events[0].Flow.TCPState = "ESTABLISHED"
	events[0].Flow.NATTranslated = true
	events[0].Flow.PacketsOut = 3
	events[0].Flow.PacketsIn = 4
	raw, _ = json.Marshal(events)
	var back []TelemetryEvent
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	h1, _ := ComputeEventsHash(events)
	h2, _ := ComputeEventsHash(back)
	if h1 != h2 || back[0].Flow.TCPState != "ESTABLISHED" || !back[0].Flow.NATTranslated || back[0].Flow.PacketsIn != 4 {
		t.Fatalf("round trip mismatch: %+v", back[0].Flow)
	}
}
