//go:build linux

package nfthelper

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Behavioural tests for the rendered proxy output chain, run against the
// real kernel with real nft in throwaway network namespaces.
//
// They need root, nft and ip, and only run when EXITWARD_NETNS_TEST=1 so a
// developer's `go test ./...` never touches netns. CI runs them in a
// dedicated job (see .github/workflows/ci.yml). Locally, use a privileged
// container, never a live gateway:
//
//	docker run --rm --privileged -v "$PWD":/src -w /src golang:1.26 sh -c \
//	  'apt-get update -qq && apt-get install -y -qq nftables iproute2 >/dev/null &&
//	   EXITWARD_NETNS_TEST=1 go test -run Netns -v ./internal/nfthelper/'
//
// Topology (dual-stack; every check runs for IPv4 and IPv6):
//
//	netns L (LAN client 192.0.2.10 / 2001:db8:1::10, ws-enforced in renderFixture)
//	   | veth
//	netns R "lan0" 192.0.2.1 / 2001:db8:1::1: gateway running the rendered ruleset,
//	   fwmark policy routing for TPROXY, agent sockets owned by uid 991.

const netnsProxyUID = 991

func requireNetnsEnv(t *testing.T) {
	t.Helper()
	if os.Getenv("EXITWARD_NETNS_TEST") != "1" {
		t.Skip("set EXITWARD_NETNS_TEST=1 (as root, with nft and ip) to run netns behaviour tests")
	}
	if os.Geteuid() != 0 {
		t.Fatal("EXITWARD_NETNS_TEST=1 requires root")
	}
	for _, bin := range []string{"nft", "ip"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Fatalf("EXITWARD_NETNS_TEST=1 requires %s: %v", bin, err)
		}
	}
}

func run(t *testing.T, stdin string, args ...string) {
	t.Helper()
	cmd := exec.Command(args[0], args[1:]...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// inNetns runs fn on a dedicated OS thread switched into the named netns
// with the given fsuid, so sockets created by fn are owned by that netns
// and carry sk_uid == fsuid (what nft `meta skuid` matches). The thread is
// never unlocked, so the runtime discards it instead of reusing it with a
// foreign netns or fsuid.
func inNetns(t *testing.T, name string, fsuid int, fn func() error) error {
	t.Helper()
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		f, err := os.Open("/var/run/netns/" + name)
		if err != nil {
			errc <- err
			return
		}
		defer f.Close()
		if err := unix.Setns(int(f.Fd()), unix.CLONE_NEWNET); err != nil {
			errc <- fmt.Errorf("setns %s: %w", name, err)
			return
		}
		if fsuid != 0 {
			_, _ = unix.SetfsuidRetUid(fsuid)
			if cur, _ := unix.SetfsuidRetUid(-1); cur != fsuid {
				errc <- fmt.Errorf("setfsuid %d did not take (now %d)", fsuid, cur)
				return
			}
		}
		errc <- fn()
	}()
	return <-errc
}

type netnsLab struct {
	t    *testing.T
	r, l string // netns names
}

func newNetnsLab(t *testing.T, withFix bool) *netnsLab {
	t.Helper()
	suffix := strconv.Itoa(os.Getpid()) + strconv.FormatInt(time.Now().UnixNano()%100000, 10)
	lab := &netnsLab{t: t, r: "ewr" + suffix, l: "ewl" + suffix}
	run(t, "", "ip", "netns", "add", lab.r)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", lab.r).Run() })
	run(t, "", "ip", "netns", "add", lab.l)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", lab.l).Run() })

	r := []string{"ip", "netns", "exec", lab.r}
	l := []string{"ip", "netns", "exec", lab.l}
	run(t, "", "ip", "link", "add", "ewv"+suffix, "netns", lab.r, "type", "veth", "peer", "name", "eth0", "netns", lab.l)
	run(t, "", append(r, "ip", "link", "set", "ewv"+suffix, "name", "lan0")...)
	run(t, "", append(r, "ip", "addr", "add", "192.0.2.1/24", "dev", "lan0")...)
	run(t, "", append(r, "ip", "link", "set", "lan0", "up")...)
	run(t, "", append(r, "ip", "link", "set", "lo", "up")...)
	run(t, "", append(l, "ip", "addr", "add", "192.0.2.10/24", "dev", "eth0")...)
	run(t, "", append(l, "ip", "link", "set", "eth0", "up")...)
	run(t, "", append(l, "ip", "link", "set", "lo", "up")...)
	run(t, "", append(l, "ip", "route", "add", "default", "via", "192.0.2.1")...)
	// IPv6 (nodad so addresses are usable immediately).
	run(t, "", append(r, "ip", "-6", "addr", "add", "2001:db8:1::1/64", "dev", "lan0", "nodad")...)
	run(t, "", append(l, "ip", "-6", "addr", "add", "2001:db8:1::10/64", "dev", "eth0", "nodad")...)
	run(t, "", append(l, "ip", "-6", "route", "add", "default", "via", "2001:db8:1::1")...)
	// TPROXY policy routing, as an operator configures it on the gateway.
	run(t, "", append(r, "ip", "rule", "add", "fwmark", "0x100/0xff00", "lookup", "100")...)
	run(t, "", append(r, "ip", "route", "add", "local", "0.0.0.0/0", "dev", "lo", "table", "100")...)
	run(t, "", append(r, "ip", "-6", "rule", "add", "fwmark", "0x100/0xff00", "lookup", "100")...)
	run(t, "", append(r, "ip", "-6", "route", "add", "local", "::/0", "dev", "lo", "table", "100")...)
	for _, k := range []string{"net.ipv4.conf.all.rp_filter", "net.ipv4.conf.lan0.rp_filter"} {
		run(t, "", append(r, "sysctl", "-qw", k+"=0")...)
	}

	k := newTestKey(t)
	cfg := testConfig(t, k)
	cfg.FwmarkValue, cfg.FwmarkMask = 0x100, 0xff00
	cfg.Proxy = ProxyConfig{Enabled: true, TProxyPort: 15001, ProxyUID: intp(netnsProxyUID)}
	rc, err := cfg.RenderConfig()
	if err != nil {
		t.Fatal(err)
	}
	script := mustRender(t, rc, makeBundle(k, renderFixture(k)))
	replyAccept := "\t\tmeta skuid " + strconv.Itoa(netnsProxyUID) + " ct direction reply accept\n"
	if !strings.Contains(script, replyAccept) {
		t.Fatalf("rendered script lacks %q", replyAccept)
	}
	if !withFix {
		// Reproduce the pre-fix output chain to prove the test detects
		// the regression.
		script = strings.Replace(script, replyAccept, "", 1)
	}
	run(t, script, append(r, "nft", "-f", "-")...)
	return lab
}

// listen opens a TCP listener in netns ns owned by fsuid.
func (lab *netnsLab) listen(ns string, fsuid int, addr string, transparent bool) net.Listener {
	lab.t.Helper()
	var ln net.Listener
	err := inNetns(lab.t, ns, fsuid, func() error {
		lc := net.ListenConfig{}
		if transparent {
			lc.Control = func(_, _ string, c syscall.RawConn) error {
				var serr error
				if err := c.Control(func(fd uintptr) {
					if strings.HasPrefix(addr, "[") {
						serr = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1)
					} else {
						serr = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1)
					}
				}); err != nil {
					return err
				}
				return serr
			}
		}
		var err error
		ln, err = lc.Listen(context.Background(), "tcp", addr)
		return err
	})
	if err != nil {
		lab.t.Fatalf("listen %s in %s as uid %d: %v", addr, ns, fsuid, err)
	}
	lab.t.Cleanup(func() { ln.Close() })
	return ln
}

// dial connects from netns ns as fsuid and does a one-line echo exchange.
func (lab *netnsLab) dial(ns string, fsuid int, addr string) error {
	lab.t.Helper()
	return inNetns(lab.t, ns, fsuid, func() error {
		d := net.Dialer{Timeout: 3 * time.Second}
		c, err := d.Dial("tcp", addr)
		if err != nil {
			return err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write([]byte("ping\n")); err != nil {
			return err
		}
		buf := make([]byte, 5)
		if _, err := io.ReadFull(c, buf); err != nil {
			return fmt.Errorf("read echo: %w", err)
		}
		if !bytes.Equal(buf, []byte("ping\n")) {
			return fmt.Errorf("bad echo %q", buf)
		}
		return nil
	})
}

// echo serves one-line echoes on ln and reports accepted peers' local
// address (the original destination for TPROXY sockets).
func echo(ln net.Listener) <-chan string {
	accepted := make(chan string, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c.LocalAddr().String()
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				buf := make([]byte, 5)
				if _, err := io.ReadFull(c, buf); err == nil {
					_, _ = c.Write(buf)
				}
			}()
		}
	}()
	return accepted
}

// netnsFamily holds the per-family addresses of the lab topology. They
// match renderFixture/testConfig: the client is ws-enforced (inspected by
// default), the LAN prefix is in local_cidrs and thus in proxy_deny_*, and
// the TPROXY remote is outside every rule so it gets intercepted
// (renderFixture allows 2001:db8:beef::/48, so avoid that).
type netnsFamily struct {
	name, gw, client, remote, tproxy string
}

var netnsFamilies = []netnsFamily{
	{"v4", "192.0.2.1", "192.0.2.10", "198.18.0.50", "127.0.0.1"},
	{"v6", "2001:db8:1::1", "2001:db8:1::10", "2001:db8:cafe::50", "::1"},
}

func hp(host string, port int) string { return net.JoinHostPort(host, strconv.Itoa(port)) }

func TestNetnsProxyOutputChain(t *testing.T) {
	requireNetnsEnv(t)
	for _, withFix := range []bool{true, false} {
		t.Run(fmt.Sprintf("fix=%v", withFix), func(t *testing.T) {
			lab := newNetnsLab(t, withFix)
			for _, fam := range netnsFamilies {
				t.Run(fam.name, func(t *testing.T) { lab.t = t; lab.check(t, fam, withFix) })
			}
		})
	}
}

func (lab *netnsLab) check(t *testing.T, fam netnsFamily, withFix bool) {

	// 1. A LAN client reaches an agent-uid listener on the
	// gateway (dnstap-style). The SYN-ACK and data replies carry
	// skuid 991 and a LAN destination inside proxy_deny_*.
	echo(lab.listen(lab.r, netnsProxyUID, hp(fam.gw, 6000), false))
	err := lab.dial(lab.l, 0, hp(fam.gw, 6000))
	if withFix && err != nil {
		t.Fatalf("LAN client -> agent-uid listener must succeed: %v", err)
	}
	if !withFix {
		if err == nil {
			t.Fatal("pre-fix ruleset unexpectedly let agent-uid replies through; test cannot detect the regression")
		}
		t.Logf("pre-fix LAN client -> agent listener fails as expected: %v", err)
	}

	// 2. TPROXY: an enforced+inspected LAN host's TLS flow to an
	// unlisted remote is intercepted into a transparent agent-uid
	// socket. Replies are sourced from the spoofed original
	// destination to the LAN client.
	tp := echo(lab.listen(lab.r, netnsProxyUID, hp(fam.tproxy, 15001), true))
	err = lab.dial(lab.l, 0, hp(fam.remote, 443))
	if withFix {
		if err != nil {
			t.Fatalf("TPROXY client flow must complete: %v", err)
		}
		select {
		case orig := <-tp:
			if orig != hp(fam.remote, 443) {
				t.Fatalf("TPROXY socket local addr = %s, want original destination", orig)
			}
		case <-time.After(time.Second):
			t.Fatal("flow completed but was not intercepted by the TPROXY listener")
		}
	} else if err == nil {
		t.Fatal("pre-fix ruleset unexpectedly let TPROXY replies through")
	} else {
		t.Logf("pre-fix TPROXY client flow fails as expected: %v", err)
	}

	// 3. SSRF guard: the agent uid may not originate connections
	// to LAN addresses, while root on the gateway can (control).
	lanSeen := echo(lab.listen(lab.l, 0, hp(fam.client, 7000), false))
	if err := lab.dial(lab.r, 0, hp(fam.client, 7000)); err != nil {
		t.Fatalf("control: root on gateway -> LAN listener must work: %v", err)
	}
	<-lanSeen
	err = lab.dial(lab.r, netnsProxyUID, hp(fam.client, 7000))
	if err == nil {
		t.Fatal("agent uid must not open connections to LAN destinations")
	}
	var errno syscall.Errno
	if !errors.As(err, &errno) || (errno != syscall.EHOSTUNREACH && errno != syscall.EACCES && errno != syscall.ECONNREFUSED) {
		t.Fatalf("agent-uid LAN connect should be rejected promptly, got %v", err)
	}
	t.Logf("agent-uid LAN connect rejected: %v", err)
	select {
	case <-lanSeen:
		t.Fatal("LAN listener accepted an agent-uid connection")
	case <-time.After(200 * time.Millisecond):
	}
}
