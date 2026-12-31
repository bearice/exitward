package suricata

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func statsLine(ts time.Time, packets, drops int64) string {
	return fmt.Sprintf(`{"timestamp":"%s","event_type":"stats","stats":{"capture":{"kernel_packets":%d,"kernel_drops":%d}}}`+"\n",
		ts.UTC().Format("2006-01-02T15:04:05.000000-0700"), packets, drops)
}

func appendLines(t *testing.T, path string, lines ...string) {
	t.Helper()
	fh, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	for _, l := range lines {
		if _, err := fh.WriteString(l); err != nil {
			t.Fatal(err)
		}
	}
}

func readAll(t *testing.T, f *Follower) {
	t.Helper()
	for {
		evs, cur, more, err := f.ReadBatch(100, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		f.CommitCursor(cur)
		if !more || len(evs) == 0 {
			return
		}
	}
}

func TestFollowerHealthUsesWindowedDropRate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eve.json")
	base := time.Now().UTC().Add(-time.Hour)
	// The lynx case: a large cumulative drop counter that no longer rises.
	appendLines(t, path,
		statsLine(base, 159_492_739, 10630),
		statsLine(base.Add(8*time.Second), 159_500_000, 10630),
		statsLine(base.Add(16*time.Second), 159_510_000, 10630))
	f, err := NewFollower(path, "s", "r", "lan", []string{"192.0.2.0/24"}, 0, Cursor{})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	readAll(t, f)
	// The capture window ends at "now"; evaluate at the sensor's time.
	ad, capture := f.Health(base.Add(17*time.Second), "", HealthOptions{})
	if ad.Status != "ok" || ad.Reason != "" {
		t.Fatalf("cumulative drops alone must stay ok: %+v", ad)
	}
	if f.CaptureDrops() != 10630 || capture.KernelDrops != 10630 || ad.Counters["kernel_drops"] != 10630 || capture.DropThreshold != 0.01 {
		t.Fatalf("cumulative counter must stay visible: drops=%d capture=%+v counters=%v", f.CaptureDrops(), capture, ad.Counters)
	}
	if ad.LastEventAt == nil {
		t.Fatal("last_event_at must be reported")
	}

	// A real drop burst inside the window degrades with a reason.
	appendLines(t, path, statsLine(base.Add(24*time.Second), 159_520_000, 12630))
	readAll(t, f)
	ad, capture = f.Health(base.Add(25*time.Second), "", HealthOptions{})
	if ad.Status != "degraded" || !strings.Contains(ad.Reason, "capture drops 7.34%") || capture.WindowDrops != 2000 {
		t.Fatalf("burst: %+v %+v", ad, capture)
	}
	// Drops stop; once the window slides past the burst it recovers.
	appendLines(t, path, statsLine(base.Add(6*time.Minute), 160_000_000, 12630))
	readAll(t, f)
	if ad, _ = f.Health(base.Add(6*time.Minute+time.Second), "", HealthOptions{}); ad.Status != "ok" {
		t.Fatalf("recovery: %+v", ad)
	}
	// Suricata restart resets the counters: no negative rate, no error.
	appendLines(t, path, statsLine(base.Add(6*time.Minute+10*time.Second), 5000, 0))
	readAll(t, f)
	ad, capture = f.Health(base.Add(6*time.Minute+11*time.Second), "", HealthOptions{})
	if ad.Status != "ok" || capture.Restarts != 1 || capture.WindowDrops != 0 {
		t.Fatalf("restart: %+v %+v", ad, capture)
	}
	// A read error wins.
	if ad, _ = f.Health(base.Add(6*time.Minute+12*time.Second), "boom", HealthOptions{}); ad.Status != "error" || ad.LastError != "boom" {
		t.Fatalf("read error: %+v", ad)
	}
}

func TestFollowerHealthSilenceAndParseErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eve.json")
	if err := os.WriteFile(path, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	f, err := NewFollower(path, "s", "r", "lan", nil, 0, Cursor{})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	readAll(t, f)
	start := f.startedAt
	if ad, _ := f.Health(start.Add(5*time.Minute), "", HealthOptions{}); ad.Status != "ok" {
		t.Fatalf("inside grace: %+v", ad)
	}
	ad, _ := f.Health(start.Add(11*time.Minute), "", HealthOptions{})
	if ad.Status != "degraded" || !strings.Contains(ad.Reason, "no data received since start") {
		t.Fatalf("never received: %+v", ad)
	}
	if ad, _ := f.Health(start.Add(11*time.Minute), "", HealthOptions{SilenceAfter: -1}); ad.Status != "ok" {
		t.Fatalf("silence disabled: %+v", ad)
	}

	appendLines(t, path, "not json\n", statsLine(time.Now(), 10, 0))
	readAll(t, f)
	now := time.Now().UTC()
	ad, _ = f.Health(now, "", HealthOptions{})
	if ad.Status != "ok" || ad.Counters["parse_errors"] != 1 || ad.LastEventAt == nil {
		t.Fatalf("an isolated parse error must stay ok: %+v", ad)
	}
	// An EVE log that is mostly garbage degrades.
	var junk []string
	for i := 0; i < 30; i++ {
		junk = append(junk, "{broken\n")
	}
	appendLines(t, path, junk...)
	readAll(t, f)
	ad, _ = f.Health(now.Add(time.Minute), "", HealthOptions{})
	if ad.Status != "degraded" || !strings.Contains(ad.Reason, "parse errors: 31 of 32") {
		t.Fatalf("mostly failing: %+v", ad)
	}
	// The errors age out; the lines count as data, so quiet is measured
	// from them.
	ad, _ = f.Health(now.Add(12*time.Minute), "", HealthOptions{SilenceAfter: time.Hour})
	if ad.Status != "ok" || ad.Counters["parse_errors"] != 31 {
		t.Fatalf("parse errors must age out: %+v", ad)
	}
	ad, _ = f.Health(now.Add(2*time.Hour), "", HealthOptions{SilenceAfter: time.Hour})
	if ad.Status != "degraded" || !strings.Contains(ad.Reason, "no data for") {
		t.Fatalf("quiet: %+v", ad)
	}
}
