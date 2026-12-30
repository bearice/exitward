//go:build linux

package proxy

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
)

func sockoptInt(t *testing.T, ln net.Listener, level, opt int) int {
	t.Helper()
	rc, err := ln.(*net.TCPListener).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var v int
	var serr error
	if err := rc.Control(func(fd uintptr) { v, serr = syscall.GetsockoptInt(int(fd), level, opt) }); err != nil {
		t.Fatal(err)
	}
	if serr != nil {
		t.Fatal(serr)
	}
	return v
}

// TestListenTransparentSocketOptions verifies real IP_TRANSPARENT /
// IPV6_TRANSPARENT binding. It needs CAP_NET_RAW or CAP_NET_ADMIN and
// skips (reporting why) otherwise.
func TestListenTransparentSocketOptions(t *testing.T) {
	ln, err := ListenTransparent(context.Background(), "127.0.0.1:0")
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skipf("IP_TRANSPARENT requires CAP_NET_RAW/CAP_NET_ADMIN: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if sockoptInt(t, ln, syscall.SOL_IP, ipTransparentOpt) != 1 || sockoptInt(t, ln, syscall.SOL_IP, ipFreebindOpt) != 1 ||
		sockoptInt(t, ln, syscall.SOL_SOCKET, syscall.SO_REUSEADDR) != 1 {
		t.Fatal("IPv4 transparent socket options not set")
	}
	// A transparent listener still accepts ordinary local connections, and
	// LocalAddrOrigDst reports the address the client dialled.
	go func() {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err == nil {
			c.Close()
		}
	}()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	dst, err := LocalAddrOrigDst(c)
	c.Close()
	if err != nil || dst.String() != ln.Addr().String() {
		t.Fatalf("orig dst %v %v", dst, err)
	}

	ln6, err := ListenTransparent(context.Background(), "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable for transparent listen: %v", err)
	}
	defer ln6.Close()
	if sockoptInt(t, ln6, solIPv6, ipv6Transparent) != 1 || sockoptInt(t, ln6, solIPv6, ipv6Freebind) != 1 {
		t.Fatal("IPv6 transparent socket options not set")
	}
	if _, err := ListenTransparent(context.Background(), "[::ffff:127.0.0.1]:0"); err == nil {
		t.Fatal("mapped listen address must be refused")
	}
}
