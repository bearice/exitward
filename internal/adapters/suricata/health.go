package suricata

import (
	"time"

	"github.com/bearice/exitward/internal/adapters/adapterhealth"
	"github.com/bearice/exitward/internal/protocol"
)

// AdapterName is reported in AgentHealth.AdapterStatuses.
const AdapterName = "suricata_eve"

// DefaultSilenceAfter is how long the EVE log may stay quiet (or empty after
// start) before suricata_eve is degraded. Suricata writes stats records
// every few seconds and flow/dns records continuously on a gateway, so 10
// minutes of silence means the sensor or its EVE output has stopped.
const DefaultSilenceAfter = 10 * time.Minute

// HealthOptions tunes Health. Zero values select the defaults.
type HealthOptions struct {
	// DropThreshold is the windowed capture drop fraction (0.01 = 1%) at
	// or above which the adapter is degraded.
	DropThreshold float64
	// DropMinPackets is the minimum number of dropped packets within the
	// window before DropThreshold applies (0 = 100).
	DropMinPackets int64
	// SilenceAfter: 0 = DefaultSilenceAfter, negative disables.
	SilenceAfter time.Duration
	// ParseErrors decides when EVE parse errors are material relative to
	// lines read (zero fields: adapterhealth.DefaultMalformedPolicy).
	ParseErrors adapterhealth.ErrorPolicy
}

// SetCaptureWindow changes the capture drop-rate window (default 5m).
// Call before reading.
func (f *Follower) SetCaptureWindow(d time.Duration) {
	f.capture = adapterhealth.NewCaptureWindow(d)
}

// LastLineAt is when the follower last consumed a complete EVE line.
func (f *Follower) LastLineAt() time.Time { return f.lastLineAt }

// Health builds the suricata_eve adapter status and the windowed capture
// summary at now. Rules, worst wins:
//   - error: lastErr (the collector's most recent read error) is set;
//   - degraded: the capture drop ratio over the window is >= DropThreshold
//     and at least DropMinPackets packets were dropped in it;
//   - degraded: parse errors are material within the window (default at
//     least 20 and 5% of lines read in 10 minutes; isolated errors only
//     show in Counters);
//   - degraded: no EVE line since start, or none for SilenceAfter.
//
// The cumulative kernel drop and parse error counters stay available in
// AgentHealth.CaptureDrops / ParseErrors and Adapter.Counters.
func (f *Follower) Health(now time.Time, lastErr string, opts HealthOptions) (protocol.Adapter, protocol.CaptureHealth) {
	a := protocol.Adapter{Name: AdapterName, Status: adapterhealth.StatusOK, LastError: lastErr, EventsRead: f.eventsRead}
	if lastErr != "" {
		adapterhealth.Worsen(&a, adapterhealth.StatusError, "eve read failed")
	}
	capture := f.capture.Snapshot(now)
	capture.DropThreshold = opts.DropThreshold
	if capture.DropThreshold <= 0 {
		capture.DropThreshold = adapterhealth.DefaultCaptureDropThreshold
	}
	capture.DropMinPackets = opts.DropMinPackets
	if capture.DropMinPackets <= 0 {
		capture.DropMinPackets = adapterhealth.DefaultCaptureDropMinPackets
	}
	if reason, bad := adapterhealth.Evaluate(capture, capture.DropThreshold, capture.DropMinPackets); bad {
		adapterhealth.Worsen(&a, adapterhealth.StatusDegraded, reason)
	}
	if f.parseWin == nil {
		f.parseWin = adapterhealth.NewErrorRate(opts.ParseErrors.WithDefaults(adapterhealth.DefaultMalformedPolicy), f.startedAt)
	}
	if reason, bad := f.parseWin.Check(now, f.parseErrors, f.linesRead, "parse errors"); bad {
		adapterhealth.Worsen(&a, adapterhealth.StatusDegraded, reason)
	}
	silence := opts.SilenceAfter
	if silence == 0 {
		silence = DefaultSilenceAfter
	}
	if silence < 0 {
		silence = 0
	}
	adapterhealth.Silence{Grace: silence, Quiet: silence}.Apply(&a, f.startedAt, f.lastLineAt, now)
	a.Counters = map[string]int64{
		"kernel_drops":   capture.KernelDrops,
		"kernel_packets": capture.KernelPackets,
		"parse_errors":   f.parseErrors,
		"lines_read":     f.linesRead,
	}
	return a, capture
}
