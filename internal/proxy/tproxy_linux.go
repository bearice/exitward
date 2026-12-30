//go:build linux

package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
)

// Linux socket options not exported by package syscall.
const (
	solIPv6          = 0x29 // SOL_IPV6 (== IPPROTO_IPV6)
	ipv6Transparent  = 75   // IPV6_TRANSPARENT
	ipv6Freebind     = 78   // IPV6_FREEBIND
	ipTransparentOpt = syscall.IP_TRANSPARENT
	ipFreebindOpt    = syscall.IP_FREEBIND
)

// TransparentSupported reports whether this platform can open TPROXY
// listeners.
const TransparentSupported = true

// ListenTransparent opens a TCP listener on addr (a literal IP:port) with
// SO_REUSEADDR plus IP_TRANSPARENT/IP_FREEBIND (IPv4) or
// IPV6_TRANSPARENT/IPV6_FREEBIND (IPv6), so the kernel delivers TPROXY
// redirected connections whose LocalAddr() is the client's original
// destination. It needs CAP_NET_ADMIN (or CAP_NET_RAW) but not root.
func ListenTransparent(ctx context.Context, addr string) (net.Listener, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, err
	}
	network := "tcp4"
	if ap.Addr().Is6() && !ap.Addr().Is4In6() {
		network = "tcp6"
	} else if ap.Addr().Is4In6() {
		return nil, errors.New("tproxy listen address must not be IPv4-mapped IPv6")
	}
	v6 := network == "tcp6"
	lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
		var serr error
		err := rc.Control(func(fd uintptr) {
			if serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); serr != nil {
				return
			}
			if v6 {
				if serr = syscall.SetsockoptInt(int(fd), solIPv6, ipv6Transparent, 1); serr != nil {
					return
				}
				serr = syscall.SetsockoptInt(int(fd), solIPv6, ipv6Freebind, 1)
				return
			}
			if serr = syscall.SetsockoptInt(int(fd), syscall.SOL_IP, ipTransparentOpt, 1); serr != nil {
				return
			}
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_IP, ipFreebindOpt, 1)
		})
		if err != nil {
			return err
		}
		return serr
	}}
	return lc.Listen(ctx, network, ap.String())
}
