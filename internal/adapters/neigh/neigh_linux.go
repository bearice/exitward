//go:build linux

package neigh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"
)

// Start opens a NETLINK_ROUTE multicast socket subscribed to RTNLGRP_NEIGH,
// performs an immediate synchronous RTM_GETNEIGH dump so initial bindings are
// ready before telemetry ingestion begins, and spawns a background listener
// goroutine that receives real-time kernel neighbor updates (and resyncs on ENOBUFS).
func (w *Watcher) Start(ctx context.Context, wg *sync.WaitGroup) error {
	mcastFD, err := openNetlinkSocket(rtmGrpNeigh, 1<<20, 500*time.Millisecond)
	if err != nil {
		w.setLastError(err)
		return fmt.Errorf("open netlink neighbor stream: %w", err)
	}

	// Perform initial full dump AFTER subscribing to multicast so no transition is missed.
	// Startup entries are backdated (StartupBackdate) because they predate the agent.
	if err := w.dumpAndIngest(true); err != nil {
		_ = syscall.Close(mcastFD)
		w.setLastError(err)
		return fmt.Errorf("initial netlink neighbor dump: %w", err)
	}
	w.setLastError(nil)

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer syscall.Close(mcastFD)
		w.listenLoop(ctx, mcastFD)
	}()
	return nil
}

func (w *Watcher) listenLoop(ctx context.Context, fd int) {
	buf := make([]byte, 64*1024)
	var resyncTicker *time.Ticker
	var resyncCh <-chan time.Time
	if w.resyncInterval > 0 {
		resyncTicker = time.NewTicker(w.resyncInterval)
		defer resyncTicker.Stop()
		resyncCh = resyncTicker.C
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-resyncCh:
			if err := w.dumpAndIngest(false); err != nil {
				w.setLastError(err)
			} else {
				w.setLastError(nil)
			}
		default:
		}

		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
				continue
			}
			if errors.Is(err, syscall.ENOBUFS) {
				// Kernel dropped multicast notifications under burst; perform full resync dump.
				if derr := w.dumpAndIngest(false); derr != nil {
					w.setLastError(derr)
				} else {
					w.setLastError(nil)
				}
				continue
			}
			w.setLastError(err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
			continue
		}
		if n <= 0 {
			continue
		}
		entries, _, _ := parseNetlinkMessages(buf[:n], lookupInterfaceName)
		if len(entries) > 0 {
			w.IngestEntries(entries, time.Now().UTC())
		}
		w.setLastError(nil)
	}
}

func (w *Watcher) dumpAndIngest(initial bool) error {
	fd, err := openNetlinkSocket(0, 512*1024, 3*time.Second)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)

	req := buildGetNeighRequest(1)
	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fmt.Errorf("send RTM_GETNEIGH: %w", err)
	}

	buf := make([]byte, 64*1024)
	var all []Entry
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return fmt.Errorf("recv RTM_GETNEIGH: %w", err)
		}
		entries, done, nlErrno := parseNetlinkMessages(buf[:n], lookupInterfaceName)
		all = append(all, entries...)
		if nlErrno != 0 {
			return fmt.Errorf("netlink RTM_GETNEIGH error: errno %d", nlErrno)
		}
		if done {
			break
		}
	}
	if initial {
		w.IngestInitialDump(all, time.Now().UTC())
	} else {
		w.IngestEntries(all, time.Now().UTC())
	}
	return nil
}

func openNetlinkSocket(groups uint32, rcvBuf int, rcvTimeout time.Duration) (int, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return -1, err
	}
	if rcvBuf > 0 {
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, rcvBuf)
	}
	if rcvTimeout > 0 {
		tv := syscall.NsecToTimeval(rcvTimeout.Nanoseconds())
		if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
			_ = syscall.Close(fd)
			return -1, err
		}
	}
	sa := &syscall.SockaddrNetlink{
		Family: syscall.AF_NETLINK,
		Groups: groups,
	}
	if err := syscall.Bind(fd, sa); err != nil {
		_ = syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

func lookupInterfaceName(ifIndex int) string {
	iface, err := net.InterfaceByIndex(ifIndex)
	if err != nil {
		return ""
	}
	return iface.Name
}
