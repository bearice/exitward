package crowdsec

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/correlator"
)

func TestDisabledExportIsNil(t *testing.T) {
	w, err := Open(config.CrowdSecExportConfig{})
	if err != nil || w != nil {
		t.Fatalf("disabled export: w=%v err=%v", w, err)
	}
	if err := w.ExportAnomaly(context.Background(), correlator.ExportedAnomaly{Reasons: []string{"raw_ip"}}); err != nil {
		t.Fatal(err)
	}
}

func TestExportLoopProofing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "exitward.jsonl")
	w, err := Open(config.CrowdSecExportConfig{Enabled: true, Path: path})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	a := correlator.ExportedAnomaly{NetworkID: "net-a", HostID: "h1", TargetType: "raw_ip", Target: "203.0.113.9", L4Proto: "tcp", DstPort: 8443,
		Reasons: []string{"raw_ip", "ids_alert"}, Severity: "high", Risk: 70, ReviewID: "rev-1", ObservedAt: time.Now()}
	if err := w.ExportAnomaly(ctx, a); err != nil {
		t.Fatal(err)
	}
	// Exports whose only reasons originate from IDS/TI are never re-emitted.
	if err := w.ExportAnomaly(ctx, correlator.ExportedAnomaly{NetworkID: "net-a", Reasons: []string{"ids_alert", "ti_hit"}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var lines []Record
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, r)
	}
	if len(lines) != 1 {
		t.Fatalf("expected 1 exported line, got %d", len(lines))
	}
	r := lines[0]
	if r.Provenance != "exitward" || r.ParentProvenance != "exitward" || r.EventID != EventID(a) || len(r.Reasons) != 1 || r.Reasons[0] != "raw_ip" {
		t.Fatalf("unexpected record %+v", r)
	}
	if EventID(a) != EventID(a) || EventID(a) == EventID(correlator.ExportedAnomaly{ReviewID: "rev-2"}) {
		t.Fatal("event_id must be deterministic and distinct")
	}
}
