package integration_test

import (
	"context"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/adapters/conntrack"
	"github.com/bearice/exitward/internal/dyntriage"
	"github.com/bearice/exitward/internal/store"
)

// TestAuditH2MappedPrefixParity: equivalent IPv4 and IPv4-mapped source
// scopes receive the same broad classification on create and revoke.
func TestAuditH2MappedPrefixParity(t *testing.T) {
	var broad []bool
	var canon []string
	for _, a := range []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.AddrFrom16(netip.MustParseAddr("192.0.2.1").As16())} {
		rule := dyntriage.AlertFilterSpec{Action: "drop", SID: 123, SrcCIDRs: []string{netip.PrefixFrom(a, a.BitLen()-9).String()}}
		if err := dyntriage.NormalizeAlertFilter(&rule, "fixture"); err != nil {
			t.Fatal(err)
		}
		broad = append(broad, dyntriage.IsBroadAlertFilter(rule.SrcCIDRs))
		canon = append(canon, rule.SrcCIDRs[0])
	}
	if !broad[0] || !broad[1] || canon[0] != canon[1] || canon[0] != "192.0.2.0/23" {
		t.Fatalf("broad=%v canonical=%v", broad, canon)
	}
	// Legacy/raw stored mapped prefixes are measured after unmapping.
	if !dyntriage.IsBroadAlertFilter([]string{"::ffff:192.0.2.0/112"}) || dyntriage.IsBroadAlertFilter([]string{"::ffff:192.0.2.0/120"}) {
		t.Fatal("mapped widths must be judged as IPv4")
	}
	bad := dyntriage.AlertFilterSpec{Action: "drop", SID: 1, SrcCIDRs: []string{"::ffff:0:0/80"}}
	if err := dyntriage.NormalizeAlertFilter(&bad, "x"); err == nil {
		t.Fatal("ambiguous mapped prefix must be rejected")
	}

	eachStore(t, func(t *testing.T, db store.Store) {
		e := newDynEnv(t, db)
		base := func(cidr string) map[string]any {
			return map[string]any{"network_id": "net-p", "action": "drop", "sid": 2013028, "src_cidrs": []string{cidr}, "reason": "parity"}
		}
		for _, cidr := range []string{"192.0.2.0/23", "::ffff:192.0.2.0/119"} {
			if code, _, out := e.hc.do("POST", "admin-secret", "/api/v1/agent-filters", "", base(cidr)); code != http.StatusPreconditionRequired {
				t.Fatalf("%s: want 428, got %d %v", cidr, code, out)
			}
		}
		if code, _, out := e.hc.do("POST", "admin-secret", "/api/v1/agent-filters", "", base("::ffff:0:0/80")); code != http.StatusBadRequest {
			t.Fatalf("ambiguous: want 400, got %d %v", code, out)
		}
		code, _, out := e.hc.do("POST", "admin-secret", "/api/v1/agent-filters", "", base("::ffff:192.0.2.21/128"))
		if code != http.StatusCreated {
			t.Fatalf("narrow mapped: %d %v", code, out)
		}
		af, _ := out["alert_filter"].(map[string]any)
		if cs, _ := af["src_cidrs"].([]any); len(cs) != 1 || cs[0] != "192.0.2.21/32" {
			t.Fatalf("stored prefix not canonical: %v", af)
		}
		// A legacy record stored with a raw mapped /112 (IPv4 /16) needs confirmation to revoke.
		legacy := store.AgentAlertFilterRecord{ID: store.NewID(), NetworkID: "net-p", Action: "drop", SID: 7,
			SrcCIDRs: []string{"::ffff:192.0.2.0/112"}, DstPorts: []int{}, L4Proto: "any", Reason: "legacy", CreatedBy: "t", CreatedAt: time.Now().UTC()}
		if err := db.WithPolicyTx(context.Background(), func(tx store.PolicyTx) error { return tx.InsertAgentAlertFilter(context.Background(), legacy) }); err != nil {
			t.Fatal(err)
		}
		e.confirm(t, "POST", "admin-secret", "/api/v1/agent-filters/"+legacy.ID+"/revoke", map[string]any{"network_id": "net-p", "reason": "cleanup"}, http.StatusOK)
	})
}

// TestAuditM7EmitNewLongTunnel: with conntrack emit_new the closing summary
// of an already-seen flow still raises the long-tunnel beacon review, and
// periodic sampling happens once per flow.
func TestAuditM7EmitNewLongTunnel(t *testing.T) {
	eachStore(t, func(t *testing.T, db store.Store) {
		e := newDynEnv(t, db)
		for i, emit := range []bool{false, true} {
			w, err := conntrack.NewWatcher(conntrack.Config{LocalCIDRs: []string{"192.0.2.0/24"}, EmitNew: emit, SensorInstanceID: "s", SensorRunID: "r"})
			if err != nil {
				t.Fatal(err)
			}
			dst := []string{"198.51.100.12", "198.51.100.13"}[i]
			f := conntrack.Flow{Family: 2, ID: uint32(i + 1), HasID: true, Type: conntrack.MsgNew, Orig: conntrack.Tuple{Proto: conntrack.ProtoTCP,
				Src: netip.MustParseAddr("192.0.2.21"), SrcPort: 40000, Dst: netip.MustParseAddr(dst), DstPort: 8443}}
			w.Ingest([]conntrack.Flow{f}, e.now.Add(-2*time.Hour))
			f.Type = conntrack.MsgDestroy
			f.OrigCounters.Bytes, f.ReplyCounters.Bytes = 10000, 10000
			w.Ingest([]conntrack.Flow{f}, e.now)
			evs := w.Drain(10)
			if emit && len(evs) != 2 {
				t.Fatalf("emit_new should produce NEW + DESTROY, got %d", len(evs))
			}
			e.send(t, evs...)
			items := e.reviewsFor(t, "ws-1", dst)
			if len(items) != 1 || !contains(items[0].TriggerReasons, "beacon_suspected") || !contains(items[0].TriggerReasons, "raw_ip") {
				t.Fatalf("emit_new=%v: reviews %+v", emit, items)
			}
		}
	})
}
