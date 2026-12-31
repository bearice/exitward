// Package adapterhealth holds the windowed health rules shared by agent
// adapters: recent-rate checks for cumulative counters (so a counter that
// rose once does not degrade an adapter forever), capture drop rates that
// survive sensor restarts, and silence detection for sources that are
// expected to deliver data continuously.
package adapterhealth

import (
	"fmt"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/protocol"
)

const (
	StatusOK       = "ok"
	StatusDegraded = "degraded"
	StatusError    = "error"
)

// DefaultCounterWindow is how long a counter increase keeps an adapter
// degraded after it stops rising.
const DefaultCounterWindow = 10 * time.Minute

func rank(status string) int {
	switch status {
	case StatusOK, "":
		return 0
	case StatusDegraded:
		return 1
	default:
		return 2
	}
}

// Worsen raises a.Status to status when status is worse, and appends reason
// to a.Reason. It never improves a status.
func Worsen(a *protocol.Adapter, status, reason string) {
	if rank(status) > rank(a.Status) {
		a.Status = status
	}
	if reason == "" {
		return
	}
	if a.Reason == "" {
		a.Reason = reason
	} else if !strings.Contains(a.Reason, reason) {
		a.Reason += "; " + reason
	}
}

// Dur formats a duration for operator-facing reasons (second precision).
func Dur(d time.Duration) string {
	if d < time.Second {
		return "0s"
	}
	return d.Round(time.Second).String()
}

type sample struct {
	t time.Time
	v int64
}

// Counter tracks a monotonically increasing counter and reports how much it
// rose within the trailing window. A value lower than the previous one is
// treated as a counter reset (process restart): the baseline restarts at 0.
// Counter is not safe for concurrent use.
type Counter struct {
	window  time.Duration
	samples []sample
}

// NewCounter starts a counter at value 0 at time start (the moment the
// underlying cumulative counter was created, e.g. agent start).
func NewCounter(window time.Duration, start time.Time) *Counter {
	if window <= 0 {
		window = DefaultCounterWindow
	}
	return &Counter{window: window, samples: []sample{{t: start, v: 0}}}
}

// Observe records the current cumulative value at now and returns the
// increase within the trailing window ending at now.
func (c *Counter) Observe(now time.Time, v int64) int64 {
	last := c.samples[len(c.samples)-1]
	switch {
	case v < last.v:
		c.samples = []sample{{t: now, v: 0}, {t: now, v: v}}
	case v > last.v:
		if now.Before(last.t) {
			now = last.t
		}
		c.samples = append(c.samples, sample{t: now, v: v})
	}
	cutoff := now.Add(-c.window)
	base := 0
	for i := range c.samples {
		if !c.samples[i].t.After(cutoff) {
			base = i
		}
	}
	c.samples = c.samples[base:]
	newest := c.samples[len(c.samples)-1]
	// The baseline is the value at the start of the window: the newest
	// sample at or before cutoff, or (when every change is newer) the
	// oldest one we still hold.
	if len(c.samples) == 1 && !newest.t.After(cutoff) {
		return 0
	}
	return newest.v - c.samples[0].v
}

// Silence detects sources that are expected to deliver data continuously
// but have never delivered any, or have gone quiet.
type Silence struct {
	// Grace is how long after start a source may go without any data.
	Grace time.Duration
	// Quiet is the longest acceptable gap since the last data.
	Quiet time.Duration
}

// Check returns a reason when the source counts as silent at now.
// started is when the source began listening; last is the time of the most
// recent data (zero when none ever arrived).
func (s Silence) Check(started, last, now time.Time) (string, bool) {
	if last.IsZero() {
		if s.Grace > 0 && !started.IsZero() && now.Sub(started) >= s.Grace {
			return fmt.Sprintf("no data received since start %s ago", Dur(now.Sub(started))), true
		}
		return "", false
	}
	if s.Quiet > 0 && now.Sub(last) >= s.Quiet {
		return fmt.Sprintf("no data for %s (last event %s)", Dur(now.Sub(last)), last.UTC().Format(time.RFC3339)), true
	}
	return "", false
}

// Apply records last as a.LastEventAt and degrades a (with a reason) when
// the source is silent. A disabled Silence (both thresholds 0) only records
// LastEventAt.
func (s Silence) Apply(a *protocol.Adapter, started, last, now time.Time) {
	if !last.IsZero() {
		t := last.UTC()
		a.LastEventAt = &t
	}
	if reason, silent := s.Check(started, last, now); silent {
		Worsen(a, StatusDegraded, reason)
	}
}

// CaptureSample is one sensor capture counter reading (e.g. a Suricata
// stats record): cumulative kernel packets and drops since sensor start.
type CaptureSample struct {
	At      time.Time
	Packets int64
	Drops   int64
}

// CaptureWindow computes the capture drop rate over a trailing window from
// cumulative sensor counters. A decrease in either counter means the sensor
// restarted; the window then restarts from zero so drops since the restart
// still count. Readings older than the newest one (re-reads) are ignored.
// CaptureWindow is not safe for concurrent use.
type CaptureWindow struct {
	window   time.Duration
	samples  []CaptureSample
	restarts int64
}

// DefaultCaptureWindow is the default drop-rate window.
const DefaultCaptureWindow = 5 * time.Minute

// DefaultCaptureDropThreshold is the default degraded threshold: drops as a
// fraction of packets seen by the kernel within the window (1%).
const DefaultCaptureDropThreshold = 0.01

// NewCaptureWindow returns a drop-rate tracker over window.
func NewCaptureWindow(window time.Duration) *CaptureWindow {
	if window <= 0 {
		window = DefaultCaptureWindow
	}
	return &CaptureWindow{window: window}
}

// Observe records one reading.
func (w *CaptureWindow) Observe(s CaptureSample) {
	if n := len(w.samples); n > 0 {
		last := w.samples[n-1]
		if s.At.Before(last.At) || (s.At.Equal(last.At) && s.Drops == last.Drops && s.Packets == last.Packets) {
			return
		}
		if s.Drops < last.Drops || s.Packets < last.Packets {
			w.restarts++
			w.samples = []CaptureSample{{At: s.At}}
		}
	}
	w.samples = append(w.samples, s)
	cutoff := s.At.Add(-w.window)
	base := 0
	for i := range w.samples {
		if !w.samples[i].At.After(cutoff) {
			base = i
		}
	}
	w.samples = w.samples[base:]
}

// Snapshot summarizes the window ending at the newest reading. Known is
// false until two readings (or a restart baseline and one reading) exist.
func (w *CaptureWindow) Snapshot() protocol.CaptureHealth {
	var c protocol.CaptureHealth
	c.WindowSec = int64(w.window / time.Second)
	c.Restarts = w.restarts
	if len(w.samples) == 0 {
		return c
	}
	newest := w.samples[len(w.samples)-1]
	c.KernelPackets, c.KernelDrops = newest.Packets, newest.Drops
	t := newest.At.UTC()
	c.LastSampleAt = &t
	if len(w.samples) < 2 {
		return c
	}
	base := w.samples[0]
	c.Known = true
	c.WindowPackets = newest.Packets - base.Packets
	c.WindowDrops = newest.Drops - base.Drops
	// Suricata's kernel_packets already counts dropped packets
	// (AF_PACKET tp_packets), so the ratio is drops/packets.
	if c.WindowDrops > 0 {
		if c.WindowPackets > 0 {
			c.WindowDropRatio = float64(c.WindowDrops) / float64(c.WindowPackets)
		} else {
			c.WindowDropRatio = 1
		}
	}
	return c
}

// Evaluate returns a degraded reason when the windowed drop ratio is at or
// above threshold (a fraction, e.g. 0.01 for 1%).
func Evaluate(c protocol.CaptureHealth, threshold float64) (string, bool) {
	if threshold <= 0 {
		threshold = DefaultCaptureDropThreshold
	}
	if !c.Known || c.WindowDrops <= 0 || c.WindowDropRatio < threshold {
		return "", false
	}
	return fmt.Sprintf("capture drops %.2f%% over last %s (%d of %d packets; threshold %.2f%%)",
		c.WindowDropRatio*100, Dur(time.Duration(c.WindowSec)*time.Second), c.WindowDrops, c.WindowPackets, threshold*100), true
}
