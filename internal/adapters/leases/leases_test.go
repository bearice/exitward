package leases

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

func epoch(d time.Duration) string { return strconv.FormatInt(testNow.Add(d).Unix(), 10) }

func dnsmasqFixture() string {
	return strings.Join([]string{
		epoch(time.Hour) + " 02:00:5e:10:00:01 192.0.2.10 laptop-01 01:02:00:5e:10:00:01",
		epoch(time.Hour) + " 02:00:5e:10:00:02 192.0.2.11 * *",
		epoch(-time.Minute) + " 02:00:5e:10:00:03 192.0.2.12 expired-host *", // expired
		"0 02:00:5e:10:00:04 192.0.2.13 forever *",                           // infinite lease
		epoch(time.Hour) + " 02:00:5e:10:00:05 192.0.2.14 bad\x01name *",     // control char -> no hostname
		"duid 00:01:00:01:2c:00:00:01:02:00:5e:00:00:ff",
		// IPv6: DUID-LL (00:03:00:01:<mac>)
		epoch(time.Hour) + " 12345 2001:db8:1::a1 phone-6 00:03:00:01:02:00:5e:10:00:06",
		// IPv6: DUID-LLT (00:01:00:01:<time4>:<mac>)
		epoch(time.Hour) + " 23456 2001:db8:1::a2 * 00:01:00:01:2c:00:00:02:02:00:5e:10:00:07",
		// IPv6: DUID-EN (no MAC) -> skipped
		epoch(time.Hour) + " 34567 2001:db8:1::a3 vendor 00:02:00:00:ab:11:01:02:03:04",
		"garbage line",
	}, "\n") + "\n"
}

func TestParseDnsmasq(t *testing.T) {
	got, err := ParseDnsmasq(strings.NewReader(dnsmasqFixture()), testNow)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][2]string{
		"192.0.2.10":     {"02:00:5e:10:00:01", "laptop-01"},
		"192.0.2.11":     {"02:00:5e:10:00:02", ""},
		"192.0.2.13":     {"02:00:5e:10:00:04", "forever"},
		"192.0.2.14":     {"02:00:5e:10:00:05", ""},
		"2001:db8:1::a1": {"02:00:5e:10:00:06", "phone-6"},
		"2001:db8:1::a2": {"02:00:5e:10:00:07", ""},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d leases, want %d: %+v", len(got), len(want), got)
	}
	for _, l := range got {
		w, ok := want[l.IP]
		if !ok || l.MAC != w[0] || l.Hostname != w[1] {
			t.Fatalf("unexpected lease %+v (want %v)", l, w)
		}
	}
}

func TestMACFromDUID(t *testing.T) {
	cases := map[string]string{
		"00:03:00:01:02:00:5e:10:00:06":             "02:00:5e:10:00:06",
		"00:01:00:01:2c:00:00:02:02:00:5e:10:00:07": "02:00:5e:10:00:07",
		"00:02:00:00:ab:11:01:02:03:04":             "", // DUID-EN
		"00:03:00:20:02:00:5e:10:00:06":             "", // non-Ethernet hwtype
		"00:03:00:01:01:00:5e:10:00:06":             "", // multicast MAC
		"zz":                                        "",
	}
	for in, want := range cases {
		got, ok := MACFromDUID(in)
		if (want == "") == ok || got != want {
			t.Fatalf("MACFromDUID(%q) = %q,%v want %q", in, got, ok, want)
		}
	}
}

func keaFixture() string {
	return strings.Join([]string{
		"address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id",
		"192.0.2.20,02:00:5e:10:00:20,,3600," + epoch(time.Hour) + ",1,0,0,printer.example.org.,0,,0",
		"192.0.2.21,02:00:5e:10:00:21,,3600," + epoch(time.Hour) + ",1,0,0,,0,,0",
		"192.0.2.22,02:00:5e:10:00:22,,3600," + epoch(time.Hour) + ",1,0,0,declined,1,,0", // declined
		"192.0.2.23,02:00:5e:10:00:23,,3600," + epoch(-time.Hour) + ",1,0,0,old,0,,0",     // expired
		// Journal: 192.0.2.24 first leased, then released (valid_lifetime 0).
		"192.0.2.24,02:00:5e:10:00:24,,3600," + epoch(time.Hour) + ",1,0,0,gone,0,,0",
		"192.0.2.24,02:00:5e:10:00:24,,0," + epoch(0) + ",1,0,0,gone,0,,0",
		// Journal: 192.0.2.25 renewed with a new hostname -> latest row wins.
		"192.0.2.25,02:00:5e:10:00:25,,3600," + epoch(time.Hour) + ",1,0,0,tv-old,0,,0",
		"192.0.2.25,02:00:5e:10:00:25,,3600," + epoch(2*time.Hour) + ",1,0,0,tv-new,0,,0",
	}, "\n") + "\n"
}

func TestParseKea(t *testing.T) {
	got, err := ParseKea(strings.NewReader(keaFixture()), testNow)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"192.0.2.20": "printer.example.org", "192.0.2.21": "", "192.0.2.25": "tv-new"}
	if len(got) != len(want) {
		t.Fatalf("got %+v want %v", got, want)
	}
	for _, l := range got {
		if name, ok := want[l.IP]; !ok || l.Hostname != name {
			t.Fatalf("unexpected lease %+v", l)
		}
	}
}

func TestDetectFormat(t *testing.T) {
	if f := DetectFormat([]byte(keaFixture())); f != FormatKea {
		t.Fatalf("kea detected as %s", f)
	}
	if f := DetectFormat([]byte(dnsmasqFixture())); f != FormatDnsmasq {
		t.Fatalf("dnsmasq detected as %s", f)
	}
}

func TestWatcherPollDedupAndFilter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dnsmasq.leases")
	write := func(body string) {
		t.Helper()
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, path); err != nil { // new inode, like dnsmasq
			t.Fatal(err)
		}
	}
	write(dnsmasqFixture())
	w, err := NewWatcher(path, FormatAuto, []string{"192.0.2.0/25"}, time.Second, "s1", "lan")
	if err != nil {
		t.Fatal(err)
	}
	n, err := w.Poll(testNow)
	if err != nil {
		t.Fatal(err)
	}
	// IPv6 leases are outside local_cidrs; 4 IPv4 leases remain.
	if n != 4 {
		t.Fatalf("first poll emitted %d, want 4", n)
	}
	evs := w.Drain(0)
	for _, ev := range evs {
		hb := ev.HostBinding
		if hb == nil || !hb.InitialDump || !ev.ObservedAt.Equal(testNow.Add(-StartupBackdate)) || !strings.HasPrefix(ev.EventID, "lease-") {
			t.Fatalf("initial poll event not backdated/marked: %+v", ev)
		}
		if hb.IP == "192.0.2.10" && hb.Hostname != "laptop-01" {
			t.Fatalf("hostname not propagated: %+v", hb)
		}
	}
	// Unchanged stat stamp -> no re-parse, no events.
	if n, _ := w.Poll(testNow.Add(time.Second)); n != 0 {
		t.Fatalf("unchanged file emitted %d events", n)
	}
	// Rewrite with identical content (new inode) -> parsed, but tuples deduplicated.
	write(dnsmasqFixture())
	if n, _ := w.Poll(testNow.Add(2 * time.Second)); n != 0 {
		t.Fatalf("identical tuples re-emitted %d events", n)
	}
	// Hostname change for one lease -> exactly one event, not backdated.
	write(strings.Replace(dnsmasqFixture(), "laptop-01", "laptop-renamed", 1))
	n, _ = w.Poll(testNow.Add(3 * time.Second))
	evs = w.Drain(0)
	if n != 1 || len(evs) != 1 || evs[0].HostBinding.Hostname != "laptop-renamed" || evs[0].HostBinding.InitialDump {
		t.Fatalf("expected one changed-hostname event, got %d %+v", n, evs)
	}
	if w.EventsRead() != 5 || w.LastError() != "" {
		t.Fatalf("events_read=%d last_err=%q", w.EventsRead(), w.LastError())
	}
	// Missing file surfaces as adapter error.
	_ = os.Remove(path)
	if _, err := w.Poll(testNow.Add(4 * time.Second)); err == nil || w.LastError() == "" {
		t.Fatal("expected error for missing lease file")
	}
}
