package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/agent"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/spool"
)

func testAlert(sid int, src string, i int) protocol.TelemetryEvent {
	return protocol.TelemetryEvent{
		Kind:             protocol.EventKindExternalSignal,
		EventID:          fmt.Sprintf("ev-%d-%s-%d", sid, src, i),
		SensorInstanceID: "sensor-test",
		ObservedAt:       time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC).Add(time.Duration(i) * time.Millisecond),
		Signal: &protocol.ExternalSignal{
			Source: "suricata", SignalType: "ids_alert", SrcIP: src, DstIP: "203.0.113.42", DstPort: 443, L4Proto: "tcp",
			Severity: "medium", SignatureOrScenario: fmt.Sprintf("SID:%d ET TEST", sid), Metadata: map[string]string{"sid": fmt.Sprint(sid)},
		},
	}
}

func testController(t *testing.T) *agent.AlertController {
	t.Helper()
	ac, err := agent.NewAlertController(config.AlertControlConfig{
		CoalesceWindowSec: 60,
		MaxCoalesceKeys:   4096,
		Filters:           []config.AlertFilterRule{{Reason: "noise", Action: config.AlertActionDrop, SID: 7}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return ac
}

func TestAlertStatsInAgentHealthOnly(t *testing.T) {
	ac := testController(t)
	ac.Filter([]protocol.TelemetryEvent{testAlert(7, "192.0.2.10", 0), testAlert(1, "192.0.2.10", 1), testAlert(1, "192.0.2.10", 2)})

	sp, err := spool.Open(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	h := buildHealth(sp, nil, "", nil, nil, nil, nil, ac)
	if h.DroppedAlerts != 1 || h.CoalescedAlerts != 1 {
		t.Fatalf("health totals = dropped %d coalesced %d", h.DroppedAlerts, h.CoalescedAlerts)
	}
	raw, _ := json.Marshal(h)
	if !strings.Contains(string(raw), `"dropped_alerts":1`) || !strings.Contains(string(raw), `"coalesced_alerts":1`) {
		t.Fatalf("health json missing counters: %s", raw)
	}

	// SensorStats wire format is unchanged (hash-compatible with older servers).
	ss, _ := json.Marshal(protocol.SensorStats{CaptureDrops: 1, CapturePackets: 2})
	if string(ss) != `{"capture_drops":1,"capture_packets":2}` {
		t.Fatalf("SensorStats wire format changed: %s", ss)
	}

	// Disabled controller adds nothing; omitempty keeps the health format unchanged.
	off, _ := agent.NewAlertController(config.AlertControlConfig{})
	raw, _ = json.Marshal(buildHealth(sp, nil, "", nil, nil, nil, nil, off))
	if strings.Contains(string(raw), "dropped_alerts") || strings.Contains(string(raw), "coalesced_alerts") {
		t.Fatalf("disabled controller must not add fields: %s", raw)
	}
}

func TestHeartbeatLogsDeltasAndTotals(t *testing.T) {
	ac := testController(t)
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	logAlertStats(logger, ac)
	if buf.Len() != 0 {
		t.Fatalf("no suppression must not log: %s", buf.String())
	}
	ac.Filter([]protocol.TelemetryEvent{testAlert(7, "192.0.2.10", 0), testAlert(1, "192.0.2.10", 1), testAlert(1, "192.0.2.10", 2)})
	logAlertStats(logger, ac)
	out := buf.String()
	for _, want := range []string{"dropped_delta=1", "coalesced_delta=1", "dropped_total=1", "coalesced_total=1", "rule.filters[0]"} {
		if !strings.Contains(out, want) {
			t.Fatalf("log missing %q: %s", want, out)
		}
	}
	buf.Reset()
	logAlertStats(logger, ac)
	if buf.Len() != 0 {
		t.Fatalf("drained deltas must not re-log: %s", buf.String())
	}
}

// Regression: a full batch (max_batch_events) on a heartbeat tick with pending
// suppression deltas must not exceed the event cap and must validate.
func TestFullBatchOnHeartbeatPassesValidate(t *testing.T) {
	const maxEvents = 50
	ac := testController(t)
	// Accumulate suppression deltas first.
	ac.Filter([]protocol.TelemetryEvent{testAlert(7, "192.0.2.10", 0), testAlert(1, "192.0.2.10", 1), testAlert(1, "192.0.2.10", 2)})

	// A read of maxEvents distinct alerts that are all kept.
	read := make([]protocol.TelemetryEvent, maxEvents)
	for i := range read {
		read[i] = testAlert(1, fmt.Sprintf("198.51.100.%d", i+1), 100+i)
	}
	staged, _ := filterAlerts(ac, read, int64(maxEvents)*512)
	if len(staged) != maxEvents {
		t.Fatalf("staged %d events, want %d", len(staged), maxEvents)
	}

	sp, err := spool.Open(t.TempDir(), 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	health := buildHealth(sp, nil, "", nil, nil, nil, nil, ac)
	remaining, _, err := flushEventsToSpool(sp, staged, health, nil, nil)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("flush: remaining=%d err=%v", len(remaining), err)
	}
	logAlertStats(nil, ac) // heartbeat path is log-only

	batch, _, err := sp.PeekOldest()
	if err != nil || batch == nil {
		t.Fatalf("peek: %v %v", batch, err)
	}
	if len(batch.Events) != maxEvents {
		t.Fatalf("batch has %d events, want exactly %d", len(batch.Events), maxEvents)
	}
	for _, ev := range batch.Events {
		if ev.Kind != protocol.EventKindExternalSignal {
			t.Fatalf("unexpected synthetic event %+v", ev)
		}
	}
	if batch.Health == nil || batch.Health.DroppedAlerts != 1 || batch.Health.CoalescedAlerts != 1 {
		t.Fatalf("health counters = %+v", batch.Health)
	}
	// Round-trip through JSON as the server would, then validate with the same cap.
	raw, _ := json.Marshal(batch)
	var wire protocol.IngestBatch
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	if err := wire.Validate(maxEvents, 64); err != nil {
		t.Fatalf("validate: %v", err)
	}
}

func TestFilterAlertsNeverGrowsAndScalesBytes(t *testing.T) {
	ac := testController(t)
	evs := []protocol.TelemetryEvent{testAlert(7, "192.0.2.10", 0), testAlert(1, "192.0.2.10", 1), testAlert(1, "192.0.2.10", 2), testAlert(1, "192.0.2.11", 3)}
	kept, b := filterAlerts(ac, evs, 400)
	if len(kept) != 2 || b != 200 {
		t.Fatalf("kept=%d bytes=%d", len(kept), b)
	}
	off, _ := agent.NewAlertController(config.AlertControlConfig{})
	if kept, b := filterAlerts(off, evs, 400); len(kept) != 4 || b != 400 {
		t.Fatalf("disabled: kept=%d bytes=%d", len(kept), b)
	}
}

func TestCollectorShouldFlush(t *testing.T) {
	base := flushDecision{maxEvents: 500, maxBytes: 1 << 20, flushInterval: 2 * time.Second}
	cases := []struct {
		name string
		mut  func(*flushDecision)
		want bool
	}{
		{"idle", func(d *flushDecision) {}, false},
		// Every alert suppressed: cursor advanced, nothing staged -> no empty batch.
		{"cursor only after interval", func(d *flushDecision) { d.cursorAdvanced = true; d.sinceLastFlush = time.Minute }, false},
		{"cursor only with more data", func(d *flushDecision) { d.cursorAdvanced = true; d.hasMore = true }, false},
		{"cursor only on heartbeat", func(d *flushDecision) { d.cursorAdvanced = true; d.needHB = true }, true},
		{"cursor only on rotation", func(d *flushDecision) { d.cursorAdvanced = true; d.rotated = true }, true},
		{"pending retry", func(d *flushDecision) { d.flushPending = true }, true},
		{"staged before interval", func(d *flushDecision) { d.stagedEvents = 3; d.sinceLastFlush = time.Second }, false},
		{"staged after interval", func(d *flushDecision) { d.stagedEvents = 3; d.sinceLastFlush = 2 * time.Second }, true},
		{"staged with more data", func(d *flushDecision) { d.stagedEvents = 3; d.hasMore = true }, true},
		{"staged at event cap", func(d *flushDecision) { d.stagedEvents = 500 }, true},
		{"staged at byte cap", func(d *flushDecision) { d.stagedEvents = 1; d.stagedBytes = 1 << 20 }, true},
	}
	for _, tc := range cases {
		d := base
		tc.mut(&d)
		if got := collectorShouldFlush(d); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}
