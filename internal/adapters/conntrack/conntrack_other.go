//go:build !linux

package conntrack

import (
	"context"
	"errors"
	"sync"
)

// ErrUnsupported is returned on hosts without NETLINK_NETFILTER.
var ErrUnsupported = errors.New("netfilter conntrack netlink is only supported on Linux")

// Start returns ErrUnsupported on non-Linux hosts.
func (w *Watcher) Start(_ context.Context, _ *sync.WaitGroup) error {
	w.setLastError(ErrUnsupported)
	return ErrUnsupported
}

// NetlinkDeleter is a non-Linux stub whose DeleteFlow always fails.
type NetlinkDeleter struct{}

// NewDeleter returns a stub Deleter on non-Linux hosts.
func NewDeleter() *NetlinkDeleter { return &NetlinkDeleter{} }

// DeleteFlow validates the tuple encoding, then returns ErrUnsupported.
func (d *NetlinkDeleter) DeleteFlow(_ context.Context, orig Tuple) error {
	if _, err := BuildDeleteMessage(orig, 1); err != nil {
		return err
	}
	return ErrUnsupported
}
