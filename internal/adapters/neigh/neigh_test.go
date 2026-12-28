package neigh

import (
	"net/netip"
	"testing"
	"time"
)

func TestParseNeighJSONAndDiff(t *testing.T) {
	sample := `[
	  {"dst":"192.0.2.10","dev":"lan0","lladdr":"AA:BB:CC:DD:EE:01","state":["REACHABLE"]},
	  {"dst":"2001:db8:1::abcd:1234","dev":"lan0","lladdr":"aa:bb:cc:dd:ee:01","state":["STALE"]},
	  {"dst":"fe80::1234","dev":"lan0","lladdr":"aa:bb:cc:dd:ee:01","state":["REACHABLE"]},
	  {"dst":"192.0.2.99","dev":"lan0","state":["FAILED"]},
	  {"dst":"198.51.100.5","dev":"wan0","lladdr":"aa:bb:cc:dd:ee:02","state":["REACHABLE"]},
	  {"dst":"203.0.113.5","dev":"lan0","lladdr":"aa:bb:cc:dd:ee:03","state":["REACHABLE"]}
	]`

	prefixes := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("2001:db8:1::/64"),
	}
	ifaces := map[string]struct{}{"lan0": {}}

	entries, err := ParseNeighJSON([]byte(sample), ifaces, prefixes)
	if err != nil {
		t.Fatalf("ParseNeighJSON: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 active local entries, got %d: %+v", len(entries), entries)
	}
	if entries[0].IP != "192.0.2.10" || entries[0].MAC != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("unexpected entry[0]: %+v", entries[0])
	}
	if entries[1].IP != "2001:db8:1::abcd:1234" || entries[1].MAC != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("unexpected entry[1]: %+v", entries[1])
	}

	w, err := NewWatcher("ip", []string{"lan0"}, []string{"192.0.2.0/24", "2001:db8:1::/64"}, "sensor-1", "lan0")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	evs1 := w.DiffEvents(entries, now)
	if len(evs1) != 2 {
		t.Fatalf("expected 2 initial delta events, got %d", len(evs1))
	}
	// Repeating the same snapshot emits zero events.
	evs2 := w.DiffEvents(entries, now.Add(30*time.Second))
	if len(evs2) != 0 {
		t.Fatalf("expected 0 unchanged delta events, got %d", len(evs2))
	}
	// MAC change on an IP emits 1 update event.
	entries[1].MAC = "aa:bb:cc:dd:ee:99"
	evs3 := w.DiffEvents(entries, now.Add(60*time.Second))
	if len(evs3) != 1 || evs3[0].HostBinding.MAC != "aa:bb:cc:dd:ee:99" {
		t.Fatalf("expected 1 updated binding event, got %+v", evs3)
	}
}
