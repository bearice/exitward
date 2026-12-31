package adapterhealth

import (
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/protocol"
)

var t0 = time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)

func TestCounterRecentIncreaseDecaysAndHandlesReset(t *testing.T) {
	c := NewCounter(10*time.Minute, t0)
	if n := c.Observe(t0.Add(time.Minute), 0); n != 0 {
		t.Fatalf("no increase: got %d", n)
	}
	if n := c.Observe(t0.Add(2*time.Minute), 3); n != 3 {
		t.Fatalf("rise: got %d", n)
	}
	if n := c.Observe(t0.Add(9*time.Minute), 3); n != 3 {
		t.Fatalf("still inside window: got %d", n)
	}
	if n := c.Observe(t0.Add(13*time.Minute), 3); n != 0 {
		t.Fatalf("window passed without new increase must recover: got %d", n)
	}
	if n := c.Observe(t0.Add(14*time.Minute), 5); n != 2 {
		t.Fatalf("new rise counts only the delta: got %d", n)
	}
	// A lower value is a reset: everything since the reset counts.
	if n := c.Observe(t0.Add(15*time.Minute), 1); n != 1 {
		t.Fatalf("reset: got %d", n)
	}
	if n := c.Observe(t0.Add(30*time.Minute), 1); n != 0 {
		t.Fatalf("reset ages out: got %d", n)
	}
}

func TestCaptureWindowLiveLynxCaseIsOK(t *testing.T) {
	// Observed on lynx: 10630 cumulative drops of 159,492,739 packets,
	// unchanged between two reads ~20s apart.
	w := NewCaptureWindow(5 * time.Minute)
	w.Observe(CaptureSample{At: t0, Packets: 159_492_739, Drops: 10630})
	if c := w.Snapshot(); c.Known {
		t.Fatalf("single reading must not be known: %+v", c)
	}
	w.Observe(CaptureSample{At: t0.Add(8 * time.Second), Packets: 159_500_000, Drops: 10630})
	w.Observe(CaptureSample{At: t0.Add(20 * time.Second), Packets: 159_510_000, Drops: 10630})
	c := w.Snapshot()
	if !c.Known || c.WindowDrops != 0 || c.KernelDrops != 10630 || c.KernelPackets != 159_510_000 {
		t.Fatalf("snapshot: %+v", c)
	}
	if reason, bad := Evaluate(c, 0); bad {
		t.Fatalf("cumulative drops alone must not degrade: %s", reason)
	}
}

func TestCaptureWindowRateThresholdAndRecovery(t *testing.T) {
	w := NewCaptureWindow(5 * time.Minute)
	w.Observe(CaptureSample{At: t0, Packets: 1000, Drops: 0})
	// 0.5% over the window: below the default 1%.
	w.Observe(CaptureSample{At: t0.Add(time.Minute), Packets: 101_000, Drops: 500})
	if reason, bad := Evaluate(w.Snapshot(), 0); bad {
		t.Fatalf("0.5%% must be ok at 1%% threshold: %s", reason)
	}
	if _, bad := Evaluate(w.Snapshot(), 0.004); !bad {
		t.Fatal("0.5% must degrade at a 0.4% threshold")
	}
	// A burst: 5000 more drops in 10000 packets.
	w.Observe(CaptureSample{At: t0.Add(2 * time.Minute), Packets: 111_000, Drops: 5500})
	c := w.Snapshot()
	reason, bad := Evaluate(c, 0)
	if !bad || !strings.Contains(reason, "capture drops") || !strings.Contains(reason, "5500 of 110000") {
		t.Fatalf("burst must degrade with reason: %v %q %+v", bad, reason, c)
	}
	// Drops stop; after the window slides past the burst the adapter recovers.
	w.Observe(CaptureSample{At: t0.Add(5 * time.Minute), Packets: 200_000, Drops: 5500})
	if _, bad := Evaluate(w.Snapshot(), 0); !bad {
		t.Fatal("burst still inside the 5m window")
	}
	w.Observe(CaptureSample{At: t0.Add(8 * time.Minute), Packets: 300_000, Drops: 5500})
	if reason, bad := Evaluate(w.Snapshot(), 0); bad {
		t.Fatalf("must recover once drops stop for a window: %s", reason)
	}
}

func TestCaptureWindowSensorRestartAndReread(t *testing.T) {
	w := NewCaptureWindow(5 * time.Minute)
	w.Observe(CaptureSample{At: t0, Packets: 9_000_000, Drops: 9000})
	w.Observe(CaptureSample{At: t0.Add(10 * time.Second), Packets: 9_100_000, Drops: 9000})
	// Re-read of an older record is ignored.
	w.Observe(CaptureSample{At: t0.Add(5 * time.Second), Packets: 1, Drops: 0})
	if c := w.Snapshot(); c.Restarts != 0 || c.KernelPackets != 9_100_000 {
		t.Fatalf("re-read must be ignored: %+v", c)
	}
	// Suricata restarted: counters dropped. Must not produce a negative
	// delta, and drops since the restart count.
	w.Observe(CaptureSample{At: t0.Add(20 * time.Second), Packets: 1000, Drops: 100})
	c := w.Snapshot()
	if c.Restarts != 1 || !c.Known || c.WindowPackets != 1000 || c.WindowDrops != 100 {
		t.Fatalf("restart: %+v", c)
	}
	if _, bad := Evaluate(c, 0); !bad {
		t.Fatal("10% drops right after restart must degrade")
	}
	w.Observe(CaptureSample{At: t0.Add(6 * time.Minute), Packets: 2_000_000, Drops: 100})
	if reason, bad := Evaluate(w.Snapshot(), 0); bad {
		t.Fatalf("post-restart drops age out: %s", reason)
	}
}

func TestSilence(t *testing.T) {
	s := Silence{Grace: 10 * time.Minute, Quiet: 10 * time.Minute}
	var a protocol.Adapter
	a.Status = StatusOK
	s.Apply(&a, t0, time.Time{}, t0.Add(5*time.Minute))
	if a.Status != StatusOK || a.LastEventAt != nil {
		t.Fatalf("within grace: %+v", a)
	}
	s.Apply(&a, t0, time.Time{}, t0.Add(7*time.Hour))
	if a.Status != StatusDegraded || !strings.Contains(a.Reason, "no data received since start 7h0m0s ago") {
		t.Fatalf("never received: %+v", a)
	}

	b := protocol.Adapter{Status: StatusOK}
	last := t0.Add(time.Hour)
	s.Apply(&b, t0, last, last.Add(9*time.Minute))
	if b.Status != StatusOK || b.LastEventAt == nil || !b.LastEventAt.Equal(last) {
		t.Fatalf("recent data: %+v", b)
	}
	s.Apply(&b, t0, last, last.Add(30*time.Minute))
	if b.Status != StatusDegraded || !strings.Contains(b.Reason, "no data for 30m0s (last event 2026-12-31T01:00:00Z)") {
		t.Fatalf("quiet: %+v", b)
	}

	// Disabled silence never degrades; error is never improved.
	c := protocol.Adapter{Status: StatusError}
	Silence{}.Apply(&c, t0, time.Time{}, t0.Add(48*time.Hour))
	Worsen(&c, StatusDegraded, "x")
	if c.Status != StatusError || c.Reason != "x" {
		t.Fatalf("worsen: %+v", c)
	}
}
