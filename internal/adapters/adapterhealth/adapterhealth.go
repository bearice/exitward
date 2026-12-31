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

// ErrorPolicy decides when errors within a window are material: at least
// MinCount errors AND errors making up at least Ratio of all items seen in
// the window (errors included). Isolated errors therefore never degrade an
// adapter, while a source that is mostly failing always does once it
// reaches MinCount.
type ErrorPolicy struct {
	Window   time.Duration
	MinCount int64
	Ratio    float64
}

// Default error policies. Malformed input (parse/frame errors, invalid
// messages, rejected connections) is something any LAN host can produce, so
// it needs a clear pattern: 20 errors and 5% of traffic within 10 minutes.
// Real loss (queue overflow, kernel ENOBUFS) is stricter: 3 losses and 0.5%
// within 10 minutes. A single event never degrades.
var (
	DefaultMalformedPolicy = ErrorPolicy{Window: 10 * time.Minute, MinCount: 20, Ratio: 0.05}
	DefaultLossPolicy      = ErrorPolicy{Window: 10 * time.Minute, MinCount: 3, Ratio: 0.005}
)

// WithDefaults fills zero fields from def.
func (p ErrorPolicy) WithDefaults(def ErrorPolicy) ErrorPolicy {
	if p.Window <= 0 {
		p.Window = def.Window
	}
	if p.MinCount <= 0 {
		p.MinCount = def.MinCount
	}
	if p.Ratio <= 0 {
		p.Ratio = def.Ratio
	}
	return p
}

type rateSample struct {
	t           time.Time
	errs, total int64
}

// ErrorRate tracks a cumulative error counter against a cumulative total
// (items seen, errors included) over a trailing window. A decrease of either
// counter is a reset (process restart): the baseline restarts at 0.
// ErrorRate is not safe for concurrent use.
type ErrorRate struct {
	policy  ErrorPolicy
	samples []rateSample
}

// NewErrorRate starts both counters at 0 at time start.
func NewErrorRate(policy ErrorPolicy, start time.Time) *ErrorRate {
	return &ErrorRate{policy: policy, samples: []rateSample{{t: start}}}
}

// Observe records the cumulative counters at now and returns the errors and
// total within the trailing window ending at now.
func (r *ErrorRate) Observe(now time.Time, errs, total int64) (int64, int64) {
	if total < errs {
		total = errs
	}
	last := r.samples[len(r.samples)-1]
	switch {
	case errs < last.errs || total < last.total:
		r.samples = []rateSample{{t: now}, {t: now, errs: errs, total: total}}
	case errs != last.errs || total != last.total:
		if now.Before(last.t) {
			now = last.t
		}
		r.samples = append(r.samples, rateSample{t: now, errs: errs, total: total})
	}
	cutoff := now.Add(-r.policy.Window)
	base := 0
	for i := range r.samples {
		if !r.samples[i].t.After(cutoff) {
			base = i
		}
	}
	r.samples = r.samples[base:]
	newest, first := r.samples[len(r.samples)-1], r.samples[0]
	if len(r.samples) == 1 && !newest.t.After(cutoff) {
		return 0, 0
	}
	return newest.errs - first.errs, newest.total - first.total
}

// CheckCount judges errors by count alone (the policy's ratio is ignored):
// for errors whose size is unknown, such as a kernel ENOBUFS overrun that
// may have lost any number of events.
func (r *ErrorRate) CheckCount(now time.Time, errs int64, label string) (string, bool) {
	e, _ := r.Observe(now, errs, errs)
	if e <= 0 || e < r.policy.MinCount {
		return "", false
	}
	return fmt.Sprintf("%s: %d in the last %s (threshold %d)", label, e, Dur(r.policy.Window), r.policy.MinCount), true
}

// Check observes the counters and returns a reason when the window's errors
// are material under the policy. label names the errors ("parse errors").
func (r *ErrorRate) Check(now time.Time, errs, total int64, label string) (string, bool) {
	e, n := r.Observe(now, errs, total)
	if e < r.policy.MinCount || e <= 0 {
		return "", false
	}
	if n < e {
		n = e
	}
	ratio := float64(e) / float64(n)
	if ratio < r.policy.Ratio {
		return "", false
	}
	return fmt.Sprintf("%s: %d of %d (%.1f%%) in the last %s (threshold %d and %.1f%%)",
		label, e, n, ratio*100, Dur(r.policy.Window), r.policy.MinCount, r.policy.Ratio*100), true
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

// Snapshot summarizes the window ending at now. Known is false until two
// readings (or a restart baseline and one reading) exist, and when the
// newest reading is older than the window (Stale).
func (w *CaptureWindow) Snapshot(now time.Time) protocol.CaptureHealth {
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
	// The window ends at now, not at the newest reading: when stats stop
	// arriving the rate becomes unknown instead of freezing.
	cutoff := now.Add(-w.window)
	if !newest.At.After(cutoff) {
		c.Stale = true
		return c
	}
	base := w.samples[0]
	for _, s := range w.samples {
		if !s.At.After(cutoff) {
			base = s
		}
	}
	if len(w.samples) < 2 {
		return c
	}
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

// DefaultCaptureDropMinPackets is the default minimum number of dropped
// packets in the window before the ratio counts, so a handful of drops at
// low volume (e.g. right after a sensor restart) never degrades.
const DefaultCaptureDropMinPackets = 100

// Evaluate returns a degraded reason when the windowed drop ratio is at or
// above threshold (a fraction, e.g. 0.01 for 1%) and at least minDrops
// packets were dropped in the window (0 = DefaultCaptureDropMinPackets).
func Evaluate(c protocol.CaptureHealth, threshold float64, minDrops int64) (string, bool) {
	if threshold <= 0 {
		threshold = DefaultCaptureDropThreshold
	}
	if minDrops <= 0 {
		minDrops = DefaultCaptureDropMinPackets
	}
	if !c.Known || c.WindowDrops < minDrops || c.WindowDropRatio < threshold {
		return "", false
	}
	return fmt.Sprintf("capture drops %.2f%% over last %s (%d of %d packets; threshold %.2f%% and %d packets)",
		c.WindowDropRatio*100, Dur(time.Duration(c.WindowSec)*time.Second), c.WindowDrops, c.WindowPackets, threshold*100, minDrops), true
}
