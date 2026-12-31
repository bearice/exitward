package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/adapters/suricata"
	"github.com/bearice/exitward/internal/agent"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/spool"
)

// TestBuildHealthSuricataCumulativeDropsStayOK: the lynx case. A large but
// static kernel_drops counter is reported (capture_drops, capture) without
// degrading suricata_eve.
func TestBuildHealthSuricataCumulativeDropsStayOK(t *testing.T) {
	sp, err := spool.Open(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	off, _ := agent.NewAlertController(config.AlertControlConfig{})
	path := filepath.Join(t.TempDir(), "eve.json")
	eve := `{"timestamp":"2026-12-31T10:00:00.000000+0000","event_type":"stats","stats":{"capture":{"kernel_packets":159492739,"kernel_drops":10630}}}
{"timestamp":"2026-12-31T10:00:20.000000+0000","event_type":"stats","stats":{"capture":{"kernel_packets":159600000,"kernel_drops":10630}}}
`
	if err := os.WriteFile(path, []byte(eve), 0o640); err != nil {
		t.Fatal(err)
	}
	f, err := suricata.NewFollower(path, "s", "r", "lan", []string{"192.0.2.0/24"}, 1<<20, suricata.Cursor{})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, cur, _, err := f.ReadBatch(10, 1<<20); err != nil {
		t.Fatal(err)
	} else {
		f.CommitCursor(cur)
	}
	// Evaluate shortly after the sensor's last stats record.
	nowFunc = func() time.Time { return time.Date(2026, 12, 31, 10, 0, 30, 0, time.UTC) }
	defer func() { nowFunc = time.Now }()
	h := buildHealth(sp, f, "", nil, nil, nil, nil, off)
	if len(h.AdapterStatuses) != 1 || h.AdapterStatuses[0].Name != "suricata_eve" || h.AdapterStatuses[0].Status != "ok" {
		t.Fatalf("suricata adapter: %+v", h.AdapterStatuses)
	}
	if h.CaptureDrops != 10630 || h.Capture == nil || !h.Capture.Known || h.Capture.WindowDrops != 0 || h.Capture.KernelDrops != 10630 {
		t.Fatalf("capture: drops=%d %+v", h.CaptureDrops, h.Capture)
	}
	raw, _ := json.Marshal(h)
	for _, want := range []string{`"capture_drops":10630`, `"capture":{"known":true`, `"last_event_at":`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("missing %s in %s", want, raw)
		}
	}
}

func TestHealthPoliciesFromConfig(t *testing.T) {
	m, l := healthPolicies(config.AgentHealthConfig{})
	if m.Window != 10*time.Minute || m.MinCount != 20 || m.Ratio != 0.05 || l.MinCount != 3 || l.Ratio != 0.005 {
		t.Fatalf("defaults: %+v %+v", m, l)
	}
	m, l = healthPolicies(config.AgentHealthConfig{ErrorWindowSec: 60, MalformedMinCount: 50, MalformedRatioPct: 10, LossMinCount: 1, LossRatioPct: 1})
	if m.Window != time.Minute || m.MinCount != 50 || m.Ratio != 0.1 || l.Window != time.Minute || l.MinCount != 1 || l.Ratio != 0.01 {
		t.Fatalf("custom: %+v %+v", m, l)
	}
}
