package adapterhealth

import (
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/protocol"
)

var t0 = time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)

func TestErrorRateIsolatedErrorsStayOK(t *testing.T) {
	r := NewErrorRate(DefaultMalformedPolicy, t0)
	// The lynx case: 19 parse errors over many hours of EVE lines.
	for h := 1; h <= 10; h++ {
		if reason, bad := r.Check(t0.Add(time.Duration(h)*time.Hour), int64(2*h), int64(h)*500_000, "parse errors"); bad {
			t.Fatalf("hour %d: isolated errors degraded: %s", h, reason)
		}
	}
	// A burst below the minimum count, even at 100% of a quiet source.
	r2 := NewErrorRate(DefaultMalformedPolicy, t0)
	if _, bad := r2.Check(t0.Add(time.Minute), 19, 19, "x"); bad {
		t.Fatal("below MinCount must stay ok")
	}
	// A mostly failing source degrades once it reaches the minimum.
	reason, bad := r2.Check(t0.Add(2*time.Minute), 25, 26, "malformed input")
	if !bad || !strings.Contains(reason, "malformed input: 25 of 26") {
		t.Fatalf("mostly failing: %v %q", bad, reason)
	}
	// Recovers once the window slides past the errors.
	if _, bad := r2.Check(t0.Add(13*time.Minute), 25, 5000, "x"); bad {
		t.Fatal("must recover")
	}
	// Many errors that are a small share of heavy traffic stay ok.
	if _, bad := r2.Check(t0.Add(14*time.Minute), 125, 105_000, "x"); bad {
		t.Fatal("100 of 100000 is below 5%")
	}
	// A counter reset (restart) is not a negative rate.
	if e, n := r2.Observe(t0.Add(15*time.Minute), 1, 10); e != 1 || n != 10 {
		t.Fatalf("reset: %d %d", e, n)
	}
}

func TestErrorPolicyDefaults(t *testing.T) {
	p := ErrorPolicy{MinCount: 7}.WithDefaults(DefaultLossPolicy)
	if p.MinCount != 7 || p.Ratio != DefaultLossPolicy.Ratio || p.Window != DefaultLossPolicy.Window {
		t.Fatalf("defaults: %+v", p)
	}
	r := NewErrorRate(DefaultLossPolicy, t0)
	if _, bad := r.Check(t0.Add(time.Second), 1, 2, "drops"); bad {
		t.Fatal("a single loss must not degrade")
	}
	if _, bad := r.Check(t0.Add(2*time.Second), 3, 100, "drops"); !bad {
		t.Fatal("3 losses at 3% must degrade")
	}
}

func TestCaptureWindowAnchoredToNow(t *testing.T) {
	w := NewCaptureWindow(5 * time.Minute)
	w.Observe(CaptureSample{At: t0, Packets: 1000, Drops: 0})
	w.Observe(CaptureSample{At: t0.Add(time.Minute), Packets: 2000, Drops: 500})
	if _, bad := Evaluate(w.Snapshot(t0.Add(time.Minute)), 0, 0); !bad {
		t.Fatal("burst must degrade")
	}
	// Stats stop arriving: the ratio must not stay frozen.
	c := w.Snapshot(t0.Add(10 * time.Minute))
	if c.Known || !c.Stale || c.KernelDrops != 500 {
		t.Fatalf("stale window: %+v", c)
	}
	if _, bad := Evaluate(c, 0, 0); bad {
		t.Fatal("stale window must not degrade")
	}
	// The window is cut at now-window, not at the newest reading.
	w.Observe(CaptureSample{At: t0.Add(4 * time.Minute), Packets: 3000, Drops: 500})
	w.Observe(CaptureSample{At: t0.Add(7 * time.Minute), Packets: 4000, Drops: 500})
	if c := w.Snapshot(t0.Add(9 * time.Minute)); !c.Known || c.WindowDrops != 0 {
		t.Fatalf("window cut at now: %+v", c)
	}
}

func TestCaptureWindowLiveLynxCaseIsOK(t *testing.T) {
	// Observed on lynx: 10630 cumulative drops of 159,492,739 packets,
	// unchanged between two reads ~20s apart.
	w := NewCaptureWindow(5 * time.Minute)
	w.Observe(CaptureSample{At: t0, Packets: 159_492_739, Drops: 10630})
	if c := w.Snapshot(w.samples[len(w.samples)-1].At); c.Known {
		t.Fatalf("single reading must not be known: %+v", c)
	}
	w.Observe(CaptureSample{At: t0.Add(8 * time.Second), Packets: 159_500_000, Drops: 10630})
	w.Observe(CaptureSample{At: t0.Add(20 * time.Second), Packets: 159_510_000, Drops: 10630})
	c := w.Snapshot(w.samples[len(w.samples)-1].At)
	if !c.Known || c.WindowDrops != 0 || c.KernelDrops != 10630 || c.KernelPackets != 159_510_000 {
		t.Fatalf("snapshot: %+v", c)
	}
	if reason, bad := Evaluate(c, 0, 0); bad {
		t.Fatalf("cumulative drops alone must not degrade: %s", reason)
	}
}

func TestCaptureWindowRateThresholdAndRecovery(t *testing.T) {
	w := NewCaptureWindow(5 * time.Minute)
	w.Observe(CaptureSample{At: t0, Packets: 1000, Drops: 0})
	// 0.5% over the window: below the default 1%.
	w.Observe(CaptureSample{At: t0.Add(time.Minute), Packets: 101_000, Drops: 500})
	if reason, bad := Evaluate(w.Snapshot(w.samples[len(w.samples)-1].At), 0, 0); bad {
		t.Fatalf("0.5%% must be ok at 1%% threshold: %s", reason)
	}
	if _, bad := Evaluate(w.Snapshot(w.samples[len(w.samples)-1].At), 0.004, 0); !bad {
		t.Fatal("0.5% must degrade at a 0.4% threshold")
	}
	// A burst: 5000 more drops in 10000 packets.
	w.Observe(CaptureSample{At: t0.Add(2 * time.Minute), Packets: 111_000, Drops: 5500})
	c := w.Snapshot(w.samples[len(w.samples)-1].At)
	reason, bad := Evaluate(c, 0, 0)
	if !bad || !strings.Contains(reason, "capture drops") || !strings.Contains(reason, "5500 of 110000") {
		t.Fatalf("burst must degrade with reason: %v %q %+v", bad, reason, c)
	}
	// Drops stop; after the window slides past the burst the adapter recovers.
	w.Observe(CaptureSample{At: t0.Add(5 * time.Minute), Packets: 200_000, Drops: 5500})
	if _, bad := Evaluate(w.Snapshot(w.samples[len(w.samples)-1].At), 0, 0); !bad {
		t.Fatal("burst still inside the 5m window")
	}
	w.Observe(CaptureSample{At: t0.Add(8 * time.Minute), Packets: 300_000, Drops: 5500})
	if reason, bad := Evaluate(w.Snapshot(w.samples[len(w.samples)-1].At), 0, 0); bad {
		t.Fatalf("must recover once drops stop for a window: %s", reason)
	}
}

func TestCaptureWindowSensorRestartAndReread(t *testing.T) {
	w := NewCaptureWindow(5 * time.Minute)
	w.Observe(CaptureSample{At: t0, Packets: 9_000_000, Drops: 9000})
	w.Observe(CaptureSample{At: t0.Add(10 * time.Second), Packets: 9_100_000, Drops: 9000})
	// Re-read of an older record is ignored.
	w.Observe(CaptureSample{At: t0.Add(5 * time.Second), Packets: 1, Drops: 0})
	if c := w.Snapshot(w.samples[len(w.samples)-1].At); c.Restarts != 0 || c.KernelPackets != 9_100_000 {
		t.Fatalf("re-read must be ignored: %+v", c)
	}
	// Suricata restarted: counters dropped. Must not produce a negative
	// delta, and drops since the restart count.
	w.Observe(CaptureSample{At: t0.Add(20 * time.Second), Packets: 1000, Drops: 100})
	c := w.Snapshot(w.samples[len(w.samples)-1].At)
	if c.Restarts != 1 || !c.Known || c.WindowPackets != 1000 || c.WindowDrops != 100 {
		t.Fatalf("restart: %+v", c)
	}
	if _, bad := Evaluate(c, 0, 0); !bad {
		t.Fatal("10% drops right after restart must degrade")
	}
	w.Observe(CaptureSample{At: t0.Add(6 * time.Minute), Packets: 2_000_000, Drops: 100})
	if reason, bad := Evaluate(w.Snapshot(w.samples[len(w.samples)-1].At), 0, 0); bad {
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

func TestCaptureDropMinimumCount(t *testing.T) {
	// Right after a restart: 10 drops of 200 packets is 5%, but only a few
	// packets; below the default minimum of 100 it stays ok.
	w := NewCaptureWindow(5 * time.Minute)
	w.Observe(CaptureSample{At: t0, Packets: 9_000_000, Drops: 9000})
	w.Observe(CaptureSample{At: t0.Add(10 * time.Second), Packets: 200, Drops: 10})
	c := w.Snapshot(t0.Add(10 * time.Second))
	if !c.Known || c.WindowDropRatio < 0.04 {
		t.Fatalf("snapshot: %+v", c)
	}
	if reason, bad := Evaluate(c, 0, 0); bad {
		t.Fatalf("10 drops must stay below the default minimum: %s", reason)
	}
	if _, bad := Evaluate(c, 0, 5); !bad {
		t.Fatal("a configured minimum of 5 must degrade")
	}
	w.Observe(CaptureSample{At: t0.Add(20 * time.Second), Packets: 2000, Drops: 150})
	if reason, bad := Evaluate(w.Snapshot(t0.Add(20*time.Second)), 0, 0); !bad || !strings.Contains(reason, "threshold 1.00% and 100 packets") {
		t.Fatalf("150 drops at 7.5%% must degrade: %v %q", bad, reason)
	}
}
