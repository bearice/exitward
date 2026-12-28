package correlator

import (
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/store"
)

func accumulate(intervals []time.Duration, minInterval int) store.BeaconStats {
	var st store.BeaconStats
	t := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	st = store.AccumulateBeacon(st, t, minInterval)
	for _, d := range intervals {
		t = t.Add(d)
		st = store.AccumulateBeacon(st, t, minInterval)
	}
	return st
}

func TestPeriodicityScore(t *testing.T) {
	bc := config.BeaconConfig{}.WithDefaults()
	regular := make([]time.Duration, 12)
	for i := range regular {
		regular[i] = 60*time.Second + time.Duration(i%2)*time.Second
	}
	st := accumulate(regular, bc.MinIntervalSec)
	if st.Samples < int64(bc.MinSamples) {
		t.Fatalf("samples=%d", st.Samples)
	}
	if s := PeriodicityScore(st, bc); s < bc.ScoreThreshold {
		t.Fatalf("regular beacon scored %.2f < %.2f", s, bc.ScoreThreshold)
	}

	jitter := []time.Duration{20 * time.Second, 300 * time.Second, 45 * time.Second, 900 * time.Second, 15 * time.Second,
		600 * time.Second, 30 * time.Second, 1200 * time.Second, 25 * time.Second, 400 * time.Second}
	if s := PeriodicityScore(accumulate(jitter, bc.MinIntervalSec), bc); s >= bc.ScoreThreshold {
		t.Fatalf("human-like traffic scored %.2f", s)
	}

	// Too few samples never scores.
	if s := PeriodicityScore(accumulate(regular[:3], bc.MinIntervalSec), bc); s != 0 {
		t.Fatalf("under-sampled stream scored %.2f", s)
	}

	// Bursts below min_interval are ignored rather than collapsing variance.
	burst := accumulate([]time.Duration{time.Second, time.Second, time.Second}, bc.MinIntervalSec)
	if burst.Samples != 0 {
		t.Fatalf("sub-interval bursts counted as samples: %d", burst.Samples)
	}
}

func TestRegistrableDomain(t *testing.T) {
	for in, want := range map[string]string{
		"a.b.example.org": "example.org",
		"example.org":     "example.org",
		"x.example.co.uk": "example.co.uk",
		"203.0.113.5":     "",
	} {
		if got := RegistrableDomain(in); got != want {
			t.Fatalf("RegistrableDomain(%q)=%q want %q", in, got, want)
		}
	}
}
