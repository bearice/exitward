// Package crowdsec writes Exitward outbound anomalies as structured JSONL that
// an external CrowdSec agent can acquire. It is disabled by default and is
// loop-proofed: every record carries provenance "exitward" plus a
// deterministic event_id, and Exitward's correlator refuses to raise reviews
// or policy input from signals bearing that provenance.
package crowdsec

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/store"
)

// DefaultReasons are the exported trigger reasons. Signals that originate from
// external sensors (ids_alert, ti_hit) are deliberately excluded so a CrowdSec
// scenario never re-amplifies its own or Suricata's decisions.
var DefaultReasons = []string{"raw_ip", "beacon_suspected", "no_sni", "sni_is_ip", "blocked_attempt"}

// Record is one exported JSONL line.
type Record struct {
	Timestamp        string   `json:"timestamp"`
	EventID          string   `json:"event_id"`
	Provenance       string   `json:"provenance"`
	ParentProvenance string   `json:"parent_provenance"`
	Program          string   `json:"program"`
	Type             string   `json:"type"`
	NetworkID        string   `json:"network_id"`
	HostID           string   `json:"host_id"`
	TargetType       string   `json:"target_type"`
	Target           string   `json:"target"`
	L4Proto          string   `json:"l4_proto"`
	DstPort          int      `json:"dst_port"`
	Reasons          []string `json:"reasons"`
	Severity         string   `json:"severity"`
	Risk             int      `json:"risk"`
	ReviewID         string   `json:"review_id"`
}

// Writer is a size-bounded, append-only JSONL exporter.
type Writer struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	reasons  map[string]struct{}
	f        *os.File
	size     int64
}

// Open creates the exporter. Returns (nil, nil) when disabled.
func Open(cfg config.CrowdSecExportConfig) (*Writer, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if cfg.Path == "" {
		return nil, fmt.Errorf("export.crowdsec.path is required")
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = 64 << 20
	}
	reasons := cfg.Reasons
	if len(reasons) == 0 {
		reasons = DefaultReasons
	}
	w := &Writer{path: cfg.Path, maxBytes: cfg.MaxBytes, reasons: map[string]struct{}{}}
	for _, r := range reasons {
		if r == "ids_alert" || r == "ti_hit" {
			continue // never re-export external-sensor provenance
		}
		w.reasons[r] = struct{}{}
	}
	if err := os.MkdirAll(filepath.Dir(cfg.Path), 0o750); err != nil {
		return nil, err
	}
	if err := w.reopen(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *Writer) reopen() error {
	f, err := os.OpenFile(w.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	w.f, w.size = f, st.Size()
	return nil
}

// EventID is deterministic per (review, reasons) so re-exports de-duplicate downstream.
func EventID(a correlator.ExportedAnomaly) string {
	rs := append([]string(nil), a.Reasons...)
	sort.Strings(rs)
	b, _ := json.Marshal([]any{a.NetworkID, a.HostID, a.TargetType, a.Target, a.L4Proto, a.DstPort, rs, a.ReviewID})
	return "exitward-" + store.SHA256Hex(b)[:32]
}

// ExportAnomaly implements correlator.AnomalyExporter.
func (w *Writer) ExportAnomaly(_ context.Context, a correlator.ExportedAnomaly) error {
	if w == nil {
		return nil
	}
	var kept []string
	for _, r := range a.Reasons {
		if _, ok := w.reasons[r]; ok {
			kept = append(kept, r)
		}
	}
	if len(kept) == 0 {
		return nil
	}
	ts := a.ObservedAt
	if ts.IsZero() {
		ts = time.Now()
	}
	rec := Record{
		Timestamp: ts.UTC().Format(time.RFC3339Nano), EventID: EventID(a), Provenance: correlator.ExitwardProvenance,
		ParentProvenance: correlator.ExitwardProvenance, Program: "exitward", Type: "exitward_outbound_anomaly",
		NetworkID: a.NetworkID, HostID: a.HostID, TargetType: a.TargetType, Target: a.Target, L4Proto: a.L4Proto,
		DstPort: a.DstPort, Reasons: kept, Severity: a.Severity, Risk: a.Risk, ReviewID: a.ReviewID,
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.size+int64(len(line)) > w.maxBytes {
		_ = w.f.Close()
		_ = os.Rename(w.path, w.path+".1")
		if err := w.reopen(); err != nil {
			return err
		}
	}
	n, err := w.f.Write(line)
	w.size += int64(n)
	return err
}

func (w *Writer) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.f.Close()
}
