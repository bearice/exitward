package suricata

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/protocol"
)

// Generic RFC 1918 / RFC 3849 / RFC 5737 test literals only.
const (
	lanV4CIDR    = "192.168.1.0/24"
	lanV6CIDR    = "2001:db8:1::/64"
	podCIDR      = "10.42.0.0/16" // L3-routed: local, but not an L2 domain
	hostMAC      = "02:00:00:00:00:01"
	hostMACUpper = "02:00:00:00:00:0A"
	routerMAC    = "02:00:00:00:00:fe"
	extV4        = "198.51.100.10"
	extV6        = "2001:db8:ff::10"
)

var etherLocal = []string{lanV4CIDR, lanV6CIDR, podCIDR}

func eveTS(sec int) string {
	return time.Date(2026, 12, 29, 10, 0, sec, 0, time.UTC).Format("2006-01-02T15:04:05.000000-0700")
}

func pktEther(src, dst string) string {
	return fmt.Sprintf(`"ether":{"ether_type":34525,"src_mac":%q,"dest_mac":%q}`, src, dst)
}

func flowEther(srcs, dsts []string) string {
	a, _ := json.Marshal(srcs)
	b, _ := json.Marshal(dsts)
	return fmt.Sprintf(`"ether":{"src_macs":%s,"dest_macs":%s}`, a, b)
}

func tlsLine(sec int, src, dst, ether string) string {
	return fmt.Sprintf(`{"timestamp":%q,"flow_id":%d,"event_type":"tls","src_ip":%q,"src_port":50000,"dest_ip":%q,"dest_port":443,"proto":"TCP","tls":{"sni":"a.example.org"},%s}`,
		eveTS(sec), 100+sec, src, dst, ether) + "\n"
}

func quicLine(sec int, src, dst, ether string) string {
	return fmt.Sprintf(`{"timestamp":%q,"flow_id":%d,"event_type":"quic","src_ip":%q,"src_port":50001,"dest_ip":%q,"dest_port":443,"proto":"UDP","quic":{"sni":"q.example.org"},%s}`,
		eveTS(sec), 200+sec, src, dst, ether) + "\n"
}

func httpLine(sec int, src, dst, ether string) string {
	return fmt.Sprintf(`{"timestamp":%q,"flow_id":%d,"event_type":"http","src_ip":%q,"src_port":50002,"dest_ip":%q,"dest_port":80,"proto":"TCP","tx_id":0,"http":{"hostname":"h.example.org","http_method":"GET","status":200},%s}`,
		eveTS(sec), 300+sec, src, dst, ether) + "\n"
}

func dnsRespLine(sec int, src string, srcPort int, dst string, dstPort int, ether string) string {
	return fmt.Sprintf(`{"timestamp":%q,"flow_id":%d,"event_type":"dns","src_ip":%q,"src_port":%d,"dest_ip":%q,"dest_port":%d,"proto":"UDP","dns":{"version":3,"type":"response","rcode":"NOERROR","queries":[{"rrname":"d.example.org","rrtype":"A"}],"answers":[{"rrname":"d.example.org","rrtype":"A","rdata":"203.0.113.7","ttl":60}]},%s}`,
		eveTS(sec), 400+sec, src, srcPort, dst, dstPort, ether) + "\n"
}

func flowLine(sec, startSec int, src, dst, ether string) string {
	return fmt.Sprintf(`{"timestamp":%q,"flow_id":%d,"event_type":"flow","src_ip":%q,"src_port":50003,"dest_ip":%q,"dest_port":443,"proto":"TCP","app_proto":"tls","flow":{"bytes_toserver":100,"bytes_toclient":200,"start":%q,"end":%q,"state":"closed"},%s}`,
		eveTS(sec), 500+sec, src, dst, eveTS(startSec), eveTS(sec), ether) + "\n"
}

func alertLine(sec int, src, dst, ether string) string {
	return fmt.Sprintf(`{"timestamp":%q,"flow_id":%d,"event_type":"alert","src_ip":%q,"src_port":51000,"dest_ip":%q,"dest_port":443,"proto":"TCP","alert":{"action":"allowed","signature_id":900123,"signature":"Test","category":"Test","severity":2},%s}`,
		eveTS(sec), 600+sec, src, dst, ether) + "\n"
}

type etherFixture struct {
	t    *testing.T
	path string
	f    *Follower
	now  time.Time
}

func newEtherFixture(t *testing.T, cfg *EthernetBinding, lines ...string) *etherFixture {
	t.Helper()
	path := filepath.Join(t.TempDir(), "eve.json")
	if err := os.WriteFile(path, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	f, err := NewFollower(path, "sensor-a", "run-1", "lan", etherLocal, 1<<20, Cursor{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	fx := &etherFixture{t: t, path: path, f: f, now: time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)}
	if cfg != nil {
		c := *cfg
		if c.CIDRs == nil {
			c.CIDRs = []string{lanV4CIDR, lanV6CIDR}
		}
		c.Now = func() time.Time { return fx.now }
		if err := f.EnableEthernetBinding(c); err != nil {
			t.Fatal(err)
		}
	}
	fx.append(lines...)
	return fx
}

func (fx *etherFixture) append(lines ...string) {
	fx.t.Helper()
	fh, err := os.OpenFile(fx.path, os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		fx.t.Fatal(err)
	}
	defer fh.Close()
	for _, l := range lines {
		if _, err := fh.WriteString(l); err != nil {
			fx.t.Fatal(err)
		}
	}
}

func (fx *etherFixture) read(start Cursor, lim ReadLimits) BatchResult {
	fx.t.Helper()
	res, err := fx.f.ReadBatchLimited(start, lim)
	if err != nil {
		fx.t.Fatal(err)
	}
	return res
}

func (fx *etherFixture) readAll() BatchResult {
	fx.t.Helper()
	res := fx.read(fx.f.Cursor(), ReadLimits{MaxEvents: 100, MaxBytes: 1 << 20})
	fx.f.CommitCursor(res.Cursor)
	return res
}

func bindings(evs []protocol.TelemetryEvent) []protocol.TelemetryEvent {
	var out []protocol.TelemetryEvent
	for _, e := range evs {
		if e.Kind == protocol.EventKindHostBinding {
			out = append(out, e)
		}
	}
	return out
}

func jsonSize(ev *protocol.TelemetryEvent) (int64, bool) {
	b, err := json.Marshal(ev)
	return int64(len(b)), err == nil
}

// Every record type binds the right endpoint, immediately before its
// triggering event, with a deterministic event id and the right timestamp.
func TestEtherBindingPerRecordType(t *testing.T) {
	cases := []struct {
		name      string
		line      string
		kind      protocol.EventKind
		wantIP    string
		wantMAC   string
		wantAtSec int
	}{
		{"tls_v6", tlsLine(1, "2001:db8:1::a1", extV6, pktEther(hostMAC, routerMAC)), protocol.EventKindL7Observation, "2001:db8:1::a1", hostMAC, 1},
		{"tls_v4", tlsLine(2, "192.168.1.21", extV4, pktEther(hostMAC, routerMAC)), protocol.EventKindL7Observation, "192.168.1.21", hostMAC, 2},
		{"quic_v6", quicLine(3, "2001:db8:1::a2", extV6, pktEther(hostMACUpper, routerMAC)), protocol.EventKindL7Observation, "2001:db8:1::a2", "02:00:00:00:00:0a", 3},
		{"http_v4", httpLine(4, "192.168.1.22", extV4, pktEther(hostMAC, routerMAC)), protocol.EventKindL7Observation, "192.168.1.22", hostMAC, 4},
		// DNS response from the resolver (src port 53): the client is dest_ip -> dest_mac.
		{"dns_resp_dest_v6", dnsRespLine(5, "2001:db8:1::53", 53, "2001:db8:1::a3", 40000, pktEther(routerMAC, hostMAC)), protocol.EventKindDNSObservation, "2001:db8:1::a3", hostMAC, 5},
		{"dns_resp_dest_v4", dnsRespLine(6, "192.168.1.1", 53, "192.168.1.23", 40001, pktEther(routerMAC, hostMAC)), protocol.EventKindDNSObservation, "192.168.1.23", hostMAC, 6},
		// DNS record logged on the client side (dest port 53): client is src_ip -> src_mac.
		{"dns_client_src_v4", dnsRespLine(7, "192.168.1.24", 40002, extV4, 53, pktEther(hostMAC, routerMAC)), protocol.EventKindDNSObservation, "192.168.1.24", hostMAC, 7},
		// flow: src_macs[0] (exactly one) and backdated to flow.start.
		{"flow_v6_backdated", flowLine(20, 8, "2001:db8:1::a4", extV6, flowEther([]string{hostMAC}, []string{routerMAC})), protocol.EventKindFlowSummary, "2001:db8:1::a4", hostMAC, 8},
		// alert outbound (src local) and inbound (dest local).
		{"alert_outbound_v4", alertLine(9, "192.168.1.25", "203.0.113.50", pktEther(hostMAC, routerMAC)), protocol.EventKindExternalSignal, "192.168.1.25", hostMAC, 9},
		{"alert_inbound_v6", alertLine(10, extV6, "2001:db8:1::a5", pktEther(routerMAC, hostMAC)), protocol.EventKindExternalSignal, "2001:db8:1::a5", hostMAC, 10},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newEtherFixture(t, &EthernetBinding{}, tc.line)
			res := fx.readAll()
			if len(res.Events) != 2 {
				t.Fatalf("want [binding, %s], got %d events: %+v", tc.kind, len(res.Events), res.Events)
			}
			b, payload := res.Events[0], res.Events[1]
			if payload.Kind != tc.kind {
				t.Fatalf("payload kind %s, want %s", payload.Kind, tc.kind)
			}
			if b.Kind != protocol.EventKindHostBinding || b.HostBinding == nil {
				t.Fatalf("first event must be the synthetic binding, got %+v", b)
			}
			hb := b.HostBinding
			if hb.IP != tc.wantIP || hb.MAC != tc.wantMAC || hb.State != EtherBindingState || hb.Withdrawn || hb.InitialDump {
				t.Fatalf("binding %+v, want ip=%s mac=%s state=%s", hb, tc.wantIP, tc.wantMAC, EtherBindingState)
			}
			sum := sha256.Sum256([]byte("ether:" + payload.EventID))
			if b.EventID != hex.EncodeToString(sum[:16]) {
				t.Fatalf("binding event id %s is not sha256(ether:+%s)[:16]", b.EventID, payload.EventID)
			}
			if want := time.Date(2026, 12, 29, 10, 0, tc.wantAtSec, 0, time.UTC); !b.ObservedAt.Equal(want) {
				t.Fatalf("binding observed_at %s, want %s", b.ObservedAt, want)
			}
			if b.SensorInstanceID != "sensor-a" || b.SensorRunID != "run-1" || b.CapturePoint != "lan" {
				t.Fatalf("binding sensor metadata %+v", b)
			}
			hash, _ := protocol.ComputeEventsHash(res.Events)
			batch := protocol.IngestBatch{SchemaVersion: protocol.SchemaVersionV1, BootEpoch: "boot", BatchSeq: 1, PayloadSHA256: hash, Events: res.Events}
			if err := batch.Validate(0, 0); err != nil {
				t.Fatalf("synthetic binding fails protocol validation: %v", err)
			}
		})
	}
}

// Disabled (default) the follower output is unchanged: no bindings, and
// ParseEveLine ignores the ether object.
func TestEtherBindingDisabledByDefault(t *testing.T) {
	line := tlsLine(1, "192.168.1.21", extV4, pktEther(hostMAC, routerMAC))
	fx := newEtherFixture(t, nil, line)
	res := fx.readAll()
	if len(res.Events) != 1 || res.Events[0].Kind != protocol.EventKindL7Observation {
		t.Fatalf("disabled binding must emit only the payload, got %+v", res.Events)
	}
	withEther, ok1, err1 := ParseEveLine([]byte(line), "s", "r", "c", nil)
	noEther, ok2, err2 := ParseEveLine([]byte(tlsLine(1, "192.168.1.21", extV4, `"x":0`)), "s", "r", "c", nil)
	l7a, _ := json.Marshal(withEther.L7)
	l7b, _ := json.Marshal(noEther.L7)
	if err1 != nil || err2 != nil || !ok1 || !ok2 || withEther.Kind != noEther.Kind || string(l7a) != string(l7b) {
		t.Fatalf("ParseEveLine must ignore ether: %+v vs %+v", withEther, noEther)
	}
}

// Strict filtering: flows with more than one source MAC, routed (non-L2)
// prefixes, ignored / multicast / broadcast / zero MACs, and missing ether
// objects never produce a binding (the payload is still emitted).
func TestEtherBindingFilters(t *testing.T) {
	cases := []struct {
		name string
		line string
	}{
		{"flow_multi_src_macs", flowLine(20, 8, "192.168.1.30", extV4, flowEther([]string{hostMAC, routerMAC}, []string{routerMAC}))},
		{"flow_no_src_macs", flowLine(20, 8, "192.168.1.30", extV4, flowEther(nil, []string{routerMAC}))},
		{"routed_pod_cidr", tlsLine(1, "10.42.3.4", extV4, pktEther(routerMAC, hostMAC))},
		{"ignored_router_mac", tlsLine(1, "192.168.1.31", extV4, pktEther(routerMAC, hostMAC))},
		{"multicast_mac", tlsLine(1, "192.168.1.32", extV4, pktEther("01:00:5e:00:00:01", routerMAC))},
		{"broadcast_mac", tlsLine(1, "192.168.1.33", extV4, pktEther("ff:ff:ff:ff:ff:ff", routerMAC))},
		{"zero_mac", tlsLine(1, "192.168.1.34", extV4, pktEther("00:00:00:00:00:00", routerMAC))},
		{"garbage_mac", tlsLine(1, "192.168.1.35", extV4, pktEther("not-a-mac", routerMAC))},
		{"no_ether", tlsLine(1, "192.168.1.36", extV4, `"x":0`)},
		// The resolver side never binds the client's MAC to its own address.
		{"dns_dest_mac_missing", dnsRespLine(5, "192.168.1.1", 53, "192.168.1.37", 40000, pktEther(routerMAC, ""))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newEtherFixture(t, &EthernetBinding{IgnoreMACs: []string{"02:00:00:00:00:FE"}}, tc.line)
			res := fx.readAll()
			if len(res.Events) != 1 || res.Events[0].Kind == protocol.EventKindHostBinding {
				t.Fatalf("want only the payload, got %+v", res.Events)
			}
		})
	}
	if err := (&Follower{}).EnableEthernetBinding(EthernetBinding{}); err == nil {
		t.Fatal("EnableEthernetBinding without CIDRs must fail")
	}
	if err := (&Follower{}).EnableEthernetBinding(EthernetBinding{CIDRs: []string{lanV4CIDR}, IgnoreMACs: []string{"01:00:5e:00:00:01"}}); err == nil {
		t.Fatal("a multicast ignore MAC must be rejected")
	}
}

// Dedup is staged per read and committed only by CommitCursor: a retry from
// the committed cursor (failed spool append) re-emits the binding.
func TestEtherBindingDedupCommittedOnlyOnCommit(t *testing.T) {
	a := tlsLine(1, "192.168.1.40", extV4, pktEther(hostMAC, routerMAC))
	b := quicLine(2, "192.168.1.40", extV4, pktEther(hostMAC, routerMAC))
	fx := newEtherFixture(t, &EthernetBinding{}, a, b)
	lim := ReadLimits{MaxEvents: 100, MaxBytes: 1 << 20}

	res := fx.read(fx.f.Cursor(), lim)
	if got := len(bindings(res.Events)); got != 1 || len(res.Events) != 3 {
		t.Fatalf("intra-batch dedup: want 1 binding + 2 payloads, got %+v", res.Events)
	}
	// The batch failed to spool: the caller retries from the committed cursor.
	retry := fx.read(fx.f.Cursor(), lim)
	if got := len(bindings(retry.Events)); got != 1 {
		t.Fatalf("uncommitted binding must be re-emitted on retry, got %d bindings", got)
	}
	fx.f.CommitCursor(retry.Cursor)

	// Committed: a later record of the same (ip, mac) is suppressed ...
	fx.append(httpLine(3, "192.168.1.40", extV4, pktEther(hostMAC, routerMAC)))
	if got := len(bindings(fx.readAll().Events)); got != 0 {
		t.Fatalf("committed binding must be deduplicated, got %d", got)
	}
	// ... unless it is observed earlier (a flow backdated before the binding).
	fx.append(flowLine(30, 0, "192.168.1.40", extV4, flowEther([]string{hostMAC}, []string{routerMAC})))
	if bs := bindings(fx.readAll().Events); len(bs) != 1 || !bs[0].ObservedAt.Equal(time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("an earlier (backdated) sighting must be re-emitted, got %+v", bs)
	}
	// A different MAC for the same IP is a new binding.
	fx.append(tlsLine(4, "192.168.1.40", extV4, pktEther(hostMACUpper, routerMAC)))
	if got := len(bindings(fx.readAll().Events)); got != 1 {
		t.Fatalf("new (ip, mac) pair must bind, got %d", got)
	}
	// TTL expiry re-emits.
	fx.now = fx.now.Add(defaultEtherTTL + time.Second)
	fx.append(tlsLine(5, "192.168.1.40", extV4, pktEther(hostMAC, routerMAC)))
	if got := len(bindings(fx.readAll().Events)); got != 1 {
		t.Fatalf("expired dedup entry must re-emit, got %d", got)
	}
}

// Successive uncommitted reads (staged batch still in memory) do not repeat
// a staged binding, but reading again from an earlier staged cursor does.
func TestEtherBindingStagedAcrossReads(t *testing.T) {
	fx := newEtherFixture(t, &EthernetBinding{}, tlsLine(1, "192.168.1.41", extV4, pktEther(hostMAC, routerMAC)))
	lim := ReadLimits{MaxEvents: 100, MaxBytes: 1 << 20}
	first := fx.read(fx.f.Cursor(), lim)
	if len(bindings(first.Events)) != 1 {
		t.Fatalf("want binding, got %+v", first.Events)
	}
	fx.append(tlsLine(2, "192.168.1.41", extV4, pktEther(hostMAC, routerMAC)))
	second := fx.read(first.Cursor, lim)
	if len(second.Events) != 1 || len(bindings(second.Events)) != 0 {
		t.Fatalf("staged binding must suppress the next staged read, got %+v", second.Events)
	}
	fx.f.CommitCursor(second.Cursor)
	if n := len(fx.f.ether.pending); n != 0 {
		t.Fatalf("commit must drain staged entries, %d left", n)
	}
	if _, ok := fx.f.ether.cache[etherKey{"192.168.1.41", hostMAC}]; !ok {
		t.Fatal("commit must move the staged entry into the cache")
	}
}

// The [binding, payload] pair is budgeted atomically against MaxEvents and
// the exact MaxBytes; a refused line is not staged, so the binding is emitted
// when the line is read again.
func TestEtherBindingAtomicBudget(t *testing.T) {
	plain := tlsLine(1, "192.168.1.50", extV4, `"x":0`)
	paired := tlsLine(2, "192.168.1.51", extV4, pktEther(hostMAC, routerMAC))

	t.Run("max_events", func(t *testing.T) {
		fx := newEtherFixture(t, &EthernetBinding{}, plain, paired)
		res := fx.read(fx.f.Cursor(), ReadLimits{MaxEvents: 2, MaxBytes: 1 << 20, EventSize: jsonSize})
		if len(res.Events) != 1 || !res.Refused || !res.HasMore || res.Cursor.Offset != int64(len(plain)) {
			t.Fatalf("pair must be refused whole: events=%d refused=%v more=%v offset=%d", len(res.Events), res.Refused, res.HasMore, res.Cursor.Offset)
		}
		if len(fx.f.ether.pending) != 0 {
			t.Fatal("a refused pair must not be staged")
		}
		next := fx.read(res.Cursor, ReadLimits{MaxEvents: 2, MaxBytes: 1 << 20, EventSize: jsonSize})
		if len(next.Events) != 2 || next.Events[0].Kind != protocol.EventKindHostBinding {
			t.Fatalf("refused pair must be emitted intact next time, got %+v", next.Events)
		}
	})

	t.Run("max_bytes", func(t *testing.T) {
		fx := newEtherFixture(t, &EthernetBinding{}, plain, paired)
		probe := fx.read(fx.f.Cursor(), ReadLimits{MaxEvents: 100, MaxBytes: 1 << 20, EventSize: jsonSize})
		var sizes []int64
		for i := range probe.Events {
			n, _ := jsonSize(&probe.Events[i])
			sizes = append(sizes, n)
		}
		// Budget fits the plain event and the payload but not the binding too.
		budget := sizes[0] + sizes[2] + sizes[1]/2
		res := fx.read(fx.f.Cursor(), ReadLimits{MaxEvents: 100, MaxBytes: budget, EventSize: jsonSize})
		if len(res.Events) != 1 || !res.Refused || res.Cursor.Offset != int64(len(plain)) {
			t.Fatalf("pair must be refused on bytes: events=%d refused=%v offset=%d", len(res.Events), res.Refused, res.Cursor.Offset)
		}
		var used int64
		for i := range res.Events {
			n, _ := jsonSize(&res.Events[i])
			used += n
		}
		if used > budget {
			t.Fatalf("byte budget overshot: %d > %d", used, budget)
		}
	})

	t.Run("max_events_1_no_wedge", func(t *testing.T) {
		fx := newEtherFixture(t, &EthernetBinding{}, paired)
		// Exact budgeting without AllowOversizeFirst: refused, nothing consumed.
		res := fx.read(fx.f.Cursor(), ReadLimits{MaxEvents: 1, MaxBytes: 1 << 20, EventSize: jsonSize})
		if len(res.Events) != 0 || !res.Refused || res.Cursor.Offset != 0 {
			t.Fatalf("want clean refusal, got events=%d refused=%v offset=%d", len(res.Events), res.Refused, res.Cursor.Offset)
		}
		// An empty batch with AllowOversizeFirst takes the atomic pair.
		res = fx.read(fx.f.Cursor(), ReadLimits{MaxEvents: 1, MaxBytes: 1 << 20, EventSize: jsonSize, AllowOversizeFirst: true})
		if len(res.Events) != 2 || res.Cursor.Offset != int64(len(paired)) {
			t.Fatalf("AllowOversizeFirst must take the pair, got %d events offset=%d", len(res.Events), res.Cursor.Offset)
		}
		// Legacy approximate callers (no EventSize) never wedge either.
		fx2 := newEtherFixture(t, &EthernetBinding{}, paired)
		evs, cur, _, err := fx2.f.ReadBatch(1, 1<<20)
		if err != nil || len(evs) != 2 || cur.Offset != int64(len(paired)) {
			t.Fatalf("ReadBatch(1) must not wedge: events=%d offset=%d err=%v", len(evs), cur.Offset, err)
		}
	})

	t.Run("oversize_first_pair", func(t *testing.T) {
		fx := newEtherFixture(t, &EthernetBinding{}, paired)
		res := fx.read(fx.f.Cursor(), ReadLimits{MaxEvents: 10, MaxBytes: 10, EventSize: jsonSize})
		if len(res.Events) != 0 || !res.Refused {
			t.Fatalf("oversize pair without AllowOversizeFirst must be refused, got %d", len(res.Events))
		}
		res = fx.read(fx.f.Cursor(), ReadLimits{MaxEvents: 10, MaxBytes: 10, EventSize: jsonSize, AllowOversizeFirst: true})
		if len(res.Events) != 2 {
			t.Fatalf("oversize pair on an empty batch must be allowed, got %d", len(res.Events))
		}
	})
}

// The committed dedup cache is bounded with deterministic oldest-first
// eviction.
func TestEtherBindingCacheBound(t *testing.T) {
	fx := newEtherFixture(t, &EthernetBinding{MaxEntries: 2})
	for i := 1; i <= 3; i++ {
		fx.append(tlsLine(i, fmt.Sprintf("192.168.1.%d", 60+i), extV4, pktEther(hostMAC, routerMAC)))
		fx.now = fx.now.Add(time.Second)
		if len(bindings(fx.readAll().Events)) != 1 {
			t.Fatalf("binding %d not emitted", i)
		}
	}
	if len(fx.f.ether.cache) != 2 || fx.f.ether.order.Len() != 2 {
		t.Fatalf("cache must hold 2 entries, has %d", len(fx.f.ether.cache))
	}
	if _, ok := fx.f.ether.cache[etherKey{"192.168.1.61", hostMAC}]; ok {
		t.Fatal("the oldest entry must be evicted first")
	}
	fx.append(tlsLine(10, "192.168.1.61", extV4, pktEther(hostMAC, routerMAC)), tlsLine(11, "192.168.1.63", extV4, pktEther(hostMAC, routerMAC)))
	if bs := bindings(fx.readAll().Events); len(bs) != 1 || bs[0].HostBinding.IP != "192.168.1.61" {
		t.Fatalf("evicted entry re-binds, cached one stays suppressed: %+v", bs)
	}
}
