package leases

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// An oversized lease file is an error, never a silently truncated parse.
func TestPollRejectsOversizedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsmasq.leases")
	body := epoch(time.Hour) + " 02:00:5e:10:00:01 192.0.2.10 laptop *\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, MaxFileBytes+1); err != nil { // sparse tail
		t.Fatal(err)
	}
	w, err := NewWatcher(path, FormatDnsmasq, nil, time.Second, "s1", "lan")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := w.Poll(testNow); !errors.Is(err, ErrFileTooLarge) || n != 0 || w.Pending() != 0 || w.LastError() == "" {
		t.Fatalf("oversized file: n=%d err=%v pending=%d", n, err, w.Pending())
	}
	// Exactly MaxFileBytes is accepted.
	if err := os.WriteFile(path, []byte(body+strings.Repeat("\n", MaxFileBytes-len(body))), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := w.Poll(testNow); err != nil || n != 1 {
		t.Fatalf("max-size file: n=%d err=%v", n, err)
	}
}

// Malformed / negative Kea numeric fields are skipped and never release an
// earlier valid lease for the address.
func TestParseKeaStrictNumbers(t *testing.T) {
	exp := epoch(time.Hour)
	hdr := "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context"
	rows := []string{hdr,
		"192.0.2.30,02:00:5e:10:00:30,,3600," + exp + ",1,0,0,good-30,0,",
		"192.0.2.30,02:00:5e:10:00:30,,abc," + exp + ",1,0,0,bad-lifetime,0,", // malformed lifetime: skipped
		"192.0.2.30,02:00:5e:10:00:30,,-5," + exp + ",1,0,0,neg-lifetime,0,",  // negative lifetime: skipped
		"192.0.2.30,02:00:5e:10:00:30,,3600,-1,1,0,0,neg-expire,0,",           // negative expire: skipped
		"192.0.2.30,02:00:5e:10:00:30,,3600,12x,1,0,0,bad-expire,0,",          // malformed expire: skipped
		"192.0.2.30,02:00:5e:10:00:30,,3600," + exp + ",1,0,0,bad-state,x,",   // malformed state: skipped
		"192.0.2.31,02:00:5e:10:00:31,,-1," + exp + ",1,0,0,only-bad,0,",      // never valid
		"192.0.2.32,02:00:5e:10:00:32,,3600," + exp + ",1,0,0,released,0,",
		"192.0.2.32,02:00:5e:10:00:32,,0," + exp + ",1,0,0,released,0,", // valid release
	}
	got, err := ParseKea(strings.NewReader(strings.Join(rows, "\n")+"\n"), testNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].IP != "192.0.2.30" || got[0].Hostname != "good-30" {
		t.Fatalf("got %+v, want only 192.0.2.30/good-30", got)
	}
}

// Conflicting dnsmasq rows for one IP keep the latest expiry (0 = infinite).
func TestParseDnsmasqDedupesPerIP(t *testing.T) {
	body := strings.Join([]string{
		epoch(time.Hour) + " 02:00:5e:10:00:41 192.0.2.40 older *",
		epoch(2*time.Hour) + " 02:00:5e:10:00:42 192.0.2.40 newer *",
		epoch(30*time.Minute) + " 02:00:5e:10:00:43 192.0.2.40 oldest *",
		epoch(time.Hour) + " 02:00:5e:10:00:44 192.0.2.41 finite *",
		"0 02:00:5e:10:00:45 192.0.2.41 infinite *",
	}, "\n") + "\n"
	got, err := ParseDnsmasq(strings.NewReader(body), testNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want one lease per IP, got %+v", got)
	}
	for _, l := range got {
		if (l.IP == "192.0.2.40" && l.Hostname != "newer") || (l.IP == "192.0.2.41" && l.Hostname != "infinite") {
			t.Fatalf("wrong winner %+v", l)
		}
	}
}

// Pending events coalesce per IP, are bounded, and overflow forces a re-parse.
func TestWatcherCoalescesAndBoundsPending(t *testing.T) {
	w, err := NewWatcher(filepath.Join(t.TempDir(), "x"), FormatDnsmasq, nil, time.Second, "s1", "lan")
	if err != nil {
		t.Fatal(err)
	}
	l := func(name string) []Lease {
		return []Lease{{IP: "192.0.2.50", MAC: "02:00:5e:10:00:50", Hostname: name}}
	}
	w.IngestLeases(l("a"), testNow, true)
	w.IngestLeases(l("b"), testNow.Add(time.Second), false)
	w.IngestLeases(l("c"), testNow.Add(2*time.Second), false)
	evs := w.Drain(0)
	if len(evs) != 1 || evs[0].HostBinding.Hostname != "c" {
		t.Fatalf("pending not coalesced per IP: %+v", evs)
	}

	many := make([]Lease, 0, MaxPending+10)
	for i := 0; i < MaxPending+10; i++ {
		many = append(many, Lease{IP: fmt.Sprintf("2001:db8:5::%x", i+1), MAC: fmt.Sprintf("02:00:5e:%02x:%02x:%02x", (i>>16)&0xff, (i>>8)&0xff, i&0xff+1)})
	}
	w2, _ := NewWatcher(filepath.Join(t.TempDir(), "x"), FormatDnsmasq, nil, time.Second, "s1", "lan")
	if n := w2.IngestLeases(many, testNow, true); n != MaxPending || w2.Pending() != MaxPending {
		t.Fatalf("pending not bounded: added=%d pending=%d", n, w2.Pending())
	}
	w2.mu.Lock()
	reparse := w2.reparse
	w2.mu.Unlock()
	if !reparse {
		t.Fatal("overflow must schedule a re-parse")
	}
	w2.Drain(0)
	// The deferred leases are emitted by the next parse.
	if n := w2.IngestLeases(many, testNow.Add(time.Second), false); n != 10 {
		t.Fatalf("deferred leases re-emitted %d, want 10", n)
	}
}

// A lease that disappears (released, or expired in place without a file
// rewrite) emits a withdrawal scoped to its MAC; the first parse never does.
func TestWatcherEmitsWithdrawals(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsmasq.leases")
	write := func(body string) {
		t.Helper()
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, path); err != nil {
			t.Fatal(err)
		}
	}
	keep := epoch(time.Hour) + " 02:00:5e:10:00:61 192.0.2.61 keep *\n"
	gone := epoch(time.Hour) + " 02:00:5e:10:00:62 192.0.2.62 gone *\n"
	short := epoch(time.Minute) + " 02:00:5e:10:00:63 192.0.2.63 short *\n"
	write(keep + gone + short)
	w, err := NewWatcher(path, FormatDnsmasq, nil, time.Second, "s1", "lan")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := w.Poll(testNow); err != nil || n != 3 {
		t.Fatalf("first poll: %d %v", n, err)
	}
	for _, ev := range w.Drain(0) {
		if ev.HostBinding.Withdrawn {
			t.Fatalf("initial parse emitted a withdrawal: %+v", ev)
		}
	}
	// Released lease removed from the file.
	write(keep + short)
	if n, _ := w.Poll(testNow.Add(time.Second)); n != 1 {
		t.Fatalf("release poll emitted %d", n)
	}
	evs := w.Drain(0)
	if len(evs) != 1 || !evs[0].HostBinding.Withdrawn || evs[0].HostBinding.IP != "192.0.2.62" || evs[0].HostBinding.MAC != "02:00:5e:10:00:62" {
		t.Fatalf("want withdrawal for 192.0.2.62, got %+v", evs)
	}
	// Short lease expires in place: same file, re-parsed after its expiry.
	if n, _ := w.Poll(testNow.Add(2 * time.Second)); n != 0 {
		t.Fatalf("unchanged file before expiry emitted %d", n)
	}
	if n, _ := w.Poll(testNow.Add(2 * time.Minute)); n != 1 {
		t.Fatalf("expiry poll emitted %d", n)
	}
	evs = w.Drain(0)
	if len(evs) != 1 || !evs[0].HostBinding.Withdrawn || evs[0].HostBinding.IP != "192.0.2.63" {
		t.Fatalf("want withdrawal for expired 192.0.2.63, got %+v", evs)
	}
}
