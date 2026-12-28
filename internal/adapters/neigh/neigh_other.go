//go:build !linux

package neigh

import (
	"context"
	"errors"
	"sync"
)

// Start returns an unsupported error on non-Linux hosts where NETLINK_ROUTE is unavailable.
func (w *Watcher) Start(_ context.Context, _ *sync.WaitGroup) error {
	err := errors.New("netlink neighbor sync is only supported on Linux")
	w.setLastError(err)
	return err
}
