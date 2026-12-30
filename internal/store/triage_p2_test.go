package store

import (
	"testing"
	"time"
)

func TestResetBeaconAfterDismissal(t *testing.T) {
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	last := base.Add(3 * time.Minute)
	acc := BeaconStats{Samples: 3, MeanSec: 60, M2: 0, LastStart: &last, BeaconScore: 1}
	cutoff := base.Add(4 * time.Minute)

	if got := ResetBeaconAfterDismissal(acc, base.Add(5*time.Minute), time.Time{}); got.Samples != 3 {
		t.Fatalf("zero cutoff must not reset: %+v", got)
	}
	if got := ResetBeaconAfterDismissal(acc, cutoff, cutoff); got.Samples != 3 || got.BeaconScore != 1 {
		t.Fatalf("flow at resolved_at is historical, must not reset: %+v", got)
	}
	if got := ResetBeaconAfterDismissal(acc, base.Add(5*time.Minute), cutoff); got.Samples != 0 || got.LastStart != nil || got.BeaconScore != 0 {
		t.Fatalf("first post-dismissal flow must restart the accumulator: %+v", got)
	}
	fresh := cutoff.Add(time.Minute)
	restarted := BeaconStats{Samples: 1, MeanSec: 60, LastStart: &fresh}
	if got := ResetBeaconAfterDismissal(restarted, cutoff.Add(2*time.Minute), cutoff); got.Samples != 1 {
		t.Fatalf("accumulator already restarted after the dismissal must be kept: %+v", got)
	}
	if got := ResetBeaconAfterDismissal(BeaconStats{}, cutoff.Add(time.Minute), cutoff); got.LastStart != nil {
		t.Fatalf("empty accumulator: %+v", got)
	}
	// Folding: the post-dismissal sequence needs MinSamples fresh intervals.
	st := acc
	for i := 1; i <= 4; i++ {
		fs := cutoff.Add(time.Duration(i) * time.Minute)
		st = AccumulateBeacon(ResetBeaconAfterDismissal(st, fs, cutoff), fs, 10)
	}
	if st.Samples != 3 || st.MeanSec != 60 || !st.LastStart.Equal(cutoff.Add(4*time.Minute)) {
		t.Fatalf("post-dismissal accumulator: %+v", st)
	}
}

func TestReverseDNSTarget(t *testing.T) {
	for _, tc := range []struct {
		r    ReviewItemRecord
		want string
		ok   bool
	}{
		{ReviewItemRecord{TargetType: "raw_ip", Target: "203.0.113.9"}, "203.0.113.9", true},
		{ReviewItemRecord{TargetType: "raw_ip", Target: "::ffff:203.0.113.9"}, "203.0.113.9", true},
		{ReviewItemRecord{TargetType: "raw_ip", Target: "2001:db8::1"}, "2001:db8::1", true},
		{ReviewItemRecord{TargetType: "raw_ip", Target: "__cardinality_overflow__"}, "", false},
		{ReviewItemRecord{TargetType: "domain", Target: "203.0.113.9"}, "", false},
		{ReviewItemRecord{TargetType: "domain", Target: "example.com"}, "", false},
	} {
		got, ok := ReverseDNSTarget(tc.r)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("ReverseDNSTarget(%+v) = %q %v", tc.r, got, ok)
		}
	}
	if ReverseDNSWindow != 7*24*time.Hour || ReverseDNSMaxDomains != 20 || ReverseDNSScanRows <= ReverseDNSMaxDomains {
		t.Fatal("reverse DNS bounds changed")
	}
}
