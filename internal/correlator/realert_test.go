package correlator

import (
	"testing"
	"time"

	"github.com/bearice/exitward/internal/store"
)

func TestReviewAlertDedupKey(t *testing.T) {
	created := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	rev := &store.ReviewItemRecord{ID: "rev-1", CreatedAt: created}
	day := 24 * time.Hour
	key := func(sev string, reasons []string, ev map[string]any, at time.Duration) string {
		return reviewAlertDedupKey(rev, &anomalyTrigger{reasons: reasons, severity: sev, evidence: ev}, day, created.Add(at))
	}
	rawIP := key("high", []string{"raw_ip"}, nil, time.Minute)
	if rawIP != "review:rev-1:high::0" {
		t.Fatalf("raw_ip key %q", rawIP)
	}
	// Weak reasons of one connection, and hourly repeats, collapse.
	for _, k := range []string{
		key("high", []string{"sni_is_ip"}, nil, time.Hour),
		key("high", []string{"no_sni", "raw_ip"}, nil, 23*time.Hour),
		key("high", []string{"raw_ip", "unapproved_egress"}, nil, 5*time.Hour),
	} {
		if k != rawIP {
			t.Fatalf("weak repeat %q must equal %q", k, rawIP)
		}
	}
	distinct := map[string]string{
		"next window":        key("high", []string{"raw_ip"}, nil, day+time.Minute),
		"higher severity":    key("critical", []string{"raw_ip"}, nil, time.Hour),
		"ids sid 1":          key("high", []string{"ids_alert"}, map[string]any{"sid": 2030001}, time.Hour),
		"ids sid 2":          key("high", []string{"ids_alert"}, map[string]any{"sid": 2030002}, time.Hour),
		"ti_hit":             key("high", []string{"ti_hit"}, nil, time.Hour),
		"policy_denied":      key("high", []string{"raw_ip", "policy_denied"}, nil, time.Hour),
		"beacon":             key("high", []string{"beacon_suspected"}, nil, time.Hour),
		"nrd":                key("high", []string{"newly_registered_domain"}, nil, time.Hour),
		"backdated sighting": key("high", []string{"raw_ip"}, nil, -time.Hour),
		"scenario a":         key("high", []string{"ids_alert"}, map[string]any{"signature": "crowdsecurity/ssh-bf"}, time.Hour),
		"scenario b":         key("high", []string{"ids_alert"}, map[string]any{"signature": "crowdsecurity/http-probing"}, time.Hour),
	}
	seen := map[string]string{rawIP: "raw_ip"}
	for name, k := range distinct {
		if name == "backdated sighting" {
			if k != rawIP {
				t.Fatalf("a sighting before creation belongs to window 0: %q", k)
			}
			continue
		}
		if prev, dup := seen[k]; dup {
			t.Fatalf("%s key %q collides with %s", name, k, prev)
		}
		seen[k] = name
	}
	if key("high", []string{"ids_alert"}, map[string]any{"sid": 2030001}, 2*time.Hour) != distinct["ids sid 1"] {
		t.Fatal("the same SID repeats within the window must collapse")
	}
}
