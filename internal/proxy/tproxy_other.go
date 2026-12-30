//go:build !linux

package proxy

import (
	"context"
	"errors"
	"net"
)

// TransparentSupported reports whether this platform can open TPROXY
// listeners.
const TransparentSupported = false

// ListenTransparent is unavailable outside Linux. Use a plain listener with
// Options.OrigDst injected (DirectListener mode) for tests.
func ListenTransparent(context.Context, string) (net.Listener, error) {
	return nil, errors.New("transparent (TPROXY) listeners require Linux")
}
