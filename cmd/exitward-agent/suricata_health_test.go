package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
