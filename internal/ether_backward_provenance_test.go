package integration_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/adapters/suricata"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

// TestEtherBackwardExtensionProvenance (SQLite + PostgreSQL): a synthetic
// suricata_ether host_binding observed earlier than the owner's open binding
// may move that binding's valid_from backwards ONLY when the open binding is
// itself an "observed" sighting of a compatible MAC (blank or equal). A
// static_inventory / operator assignment keeps its source and effective start
// (and the provisional history before it) byte-for-byte, and an observed
// binding of another MAC is never stretched by this MAC's sighting.
func TestEtherBackwardExtensionProvenance(t *testing.T) {
	for _, sr := range openRawStores(t) {
		t.Run(sr.st.Driver(), func(t *testing.T) { runEtherBackwardProvenance(t, sr) })
	}
}

func runEtherBackwardProvenance(t *testing.T, sr storeWithRaw) {
	ctx := context.Background()
	st, raw := sr.st, sr.raw
	clock := time.Now().UTC().Truncate(time.Second)
	e := newDynHostsEnv(t, st, etherDeleteConfig(0), clock)
	t1 := clock.Add(-30 * time.Minute) // the late-arriving earlier L2 sighting
	t1a := clock.Add(-20 * time.Minute)
	t2 := clock.Add(-10 * time.Minute) // the existing open binding's start
	n := 0
	ether := func(ip, mac string, at time.Time) {
		t.Helper()
		n++
		e.send(t, protocol.TelemetryEvent{Kind: protocol.EventKindHostBinding, EventID: fmt.Sprintf("ether-prov-%d", n), ObservedAt: at,
			HostBinding: &protocol.HostBindingObservation{IP: ip, MAC: mac, State: suricata.EtherBindingState}})
	}
	rows := func(ip string) string {
		t.Helper()
		return fmt.Sprint(raw.query(t, `SELECT host_id, source, mac, valid_from, COALESCE(CAST(valid_to AS TEXT), '') FROM host_address_bindings
			WHERE network_id = ? AND ip = ? ORDER BY valid_from, host_id`, dhNet, ip))
	}
	ownerAt := func(ip string, at time.Time) string {
		t.Helper()
		h, err := st.ResolveHostAt(ctx, dhNet, ip, at)
		if errors.Is(err, store.ErrNotFound) {
			return ""
		}
		if err != nil {
			t.Fatalf("ResolveHostAt %s @%s: %v", ip, at, err)
		}
		return h.ID
	}
	// provisional creates an unknown-* binding for ip starting at `at` by
	// ingesting an unattributed flow (the correlator's own provisional path).
	provisional := func(ip string, at time.Time) string {
		t.Helper()
		e.send(t, e.flowAt("prov-flow-"+ip, ip, "203.0.113.91", at))
		id := ownerAt(ip, at)
		if len(id) < 8 || id[:8] != "unknown-" {
			t.Fatalf("precondition: provisional owner of %s @%s = %q", ip, at, id)
		}
		return id
	}
	static := func(ip string, at time.Time) {
		t.Helper()
		if err := st.BindHostAddress(ctx, store.AddressBinding{NetworkID: dhNet, IP: ip, HostID: "lap-1", MAC: lapMAC,
			Source: "static_inventory", ValidFrom: at}); err != nil {
			t.Fatalf("static binding %s: %v", ip, err)
		}
	}

	// 1. static_inventory (operator) assignment: never backdated.
	ip := "192.0.2.80"
	static(ip, t2)
	before := rows(ip)
	ether(ip, lapMAC, t1)
	if after := rows(ip); after != before {
		t.Fatalf("static_inventory binding rewritten by an earlier ether sighting:\n before %s\n after  %s", before, after)
	}
	if got := ownerAt(ip, t1.Add(time.Second)); got != "" {
		t.Fatalf("static assignment effective before its start: owner@t1 = %q", got)
	}
	if got := ownerAt(ip, t2); got != "lap-1" {
		t.Fatalf("static assignment lost: owner@t2 = %q", got)
	}

	// 2. static_inventory with provisional history in the gap: neither the
	// static start nor the provisional unknown-* interval may change.
	ip = "192.0.2.81"
	unk := provisional(ip, t1a)
	static(ip, t2) // closes the provisional binding at t2
	before = rows(ip)
	ether(ip, lapMAC, t1)
	if after := rows(ip); after != before {
		t.Fatalf("provisional gap / static binding rewritten:\n before %s\n after  %s", before, after)
	}
	if got := ownerAt(ip, t1a.Add(time.Second)); got != unk {
		t.Fatalf("provisional history in the gap lost: owner@t1a = %q, want %q", got, unk)
	}
	if got := ownerAt(ip, t2); got != "lap-1" {
		t.Fatalf("static assignment lost: owner@t2 = %q", got)
	}

	// 3. observed binding of a different MAC of the same host: not extended.
	ip = "192.0.2.82"
	if err := st.BindHostAddress(ctx, store.AddressBinding{NetworkID: dhNet, IP: ip, HostID: "lap-1", MAC: "02:00:5e:00:00:71",
		Source: "observed", ValidFrom: t2}); err != nil {
		t.Fatal(err)
	}
	before = rows(ip)
	ether(ip, lapMAC, t1)
	if after := rows(ip); after != before {
		t.Fatalf("observed binding of another MAC stretched:\n before %s\n after  %s", before, after)
	}

	// 4. observed binding of the same MAC (via the ether path): extended,
	// still observed, and the provisional guess in the gap is superseded.
	ip = "192.0.2.84"
	provisional(ip, t1a)
	ether(ip, lapMAC, t2)
	if got := ownerAt(ip, t1a.Add(time.Second)); got == "lap-1" {
		t.Fatalf("precondition: lap-1 owns %s before its first sighting", ip)
	}
	ether(ip, lapMAC, t1)
	if got := ownerAt(ip, t1.Add(time.Second)); got != "lap-1" {
		t.Fatalf("observed same-MAC binding not extended backwards: owner@t1 = %q (%s)", got, rows(ip))
	}
	if got := ownerAt(ip, t1.Add(-time.Second)); got != "" {
		t.Fatalf("extension overshot t1: owner = %q", got)
	}
	if rs := raw.query(t, `SELECT host_id, source, mac FROM host_address_bindings WHERE network_id = ? AND ip = ?`, dhNet, ip); len(rs) != 1 ||
		rs[0][0] != "lap-1" || rs[0][1] != "observed" || rs[0][2] != lapMAC {
		t.Fatalf("extended binding: %v", rs)
	}

	// 5. observed binding with a blank MAC: compatible, extended.
	ip = "192.0.2.85"
	if err := st.BindHostAddress(ctx, store.AddressBinding{NetworkID: dhNet, IP: ip, HostID: "lap-1", Source: "observed", ValidFrom: t2}); err != nil {
		t.Fatal(err)
	}
	ether(ip, lapMAC, t1)
	if got := ownerAt(ip, t1.Add(time.Second)); got != "lap-1" {
		t.Fatalf("blank-MAC observed binding not extended: %s", rows(ip))
	}
}
