//go:build linux

package conntrack

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// soRcvBufForce is SO_RCVBUFFORCE (needs CAP_NET_ADMIN; bypasses rmem_max).
const soRcvBufForce = 0x21

const recvTimeout = 500 * time.Millisecond

// Start opens a NETLINK_NETFILTER socket subscribed to the
// NFNLGRP_CONNTRACK_NEW and NFNLGRP_CONNTRACK_DESTROY multicast groups and
// spawns a goroutine that drains it until ctx is cancelled.
//
// Subscribing to ctnetlink multicast groups requires CAP_NET_ADMIN.
func (w *Watcher) Start(ctx context.Context, wg *sync.WaitGroup) error {
	fd, err := openSocket(groupMaskNew|groupMaskDestroy, w.cfg.ReceiveBufferBytes, recvTimeout)
	if err != nil {
		err = fmt.Errorf("open ctnetlink event socket: %w", err)
		w.setLastError(err)
		return err
	}
	w.setLastError(nil)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer syscall.Close(fd)
		w.runLoop(ctx, func(buf []byte) (int, error) {
			n, _, err := syscall.Recvfrom(fd, buf, 0)
			return n, err
		}, time.Second, time.Now)
	}()
	return nil
}

func openSocket(groups uint32, rcvBuf int, rcvTimeout time.Duration) (int, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_NETFILTER)
	if err != nil {
		return -1, err
	}
	if rcvBuf > 0 {
		// Best effort: SO_RCVBUFFORCE ignores net.core.rmem_max when privileged.
		if syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, soRcvBufForce, rcvBuf) != nil {
			_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, rcvBuf)
		}
	}
	if rcvTimeout > 0 {
		tv := syscall.NsecToTimeval(rcvTimeout.Nanoseconds())
		if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
			_ = syscall.Close(fd)
			return -1, err
		}
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: groups}); err != nil {
		_ = syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

// NetlinkDeleter implements Deleter over a short-lived NETLINK_NETFILTER
// request socket per call (requires CAP_NET_ADMIN).
type NetlinkDeleter struct {
	seq atomic.Uint32
}

// NewDeleter returns a Deleter backed by ctnetlink.
func NewDeleter() *NetlinkDeleter { return &NetlinkDeleter{} }

// DeleteFlow sends IPCTNL_MSG_CT_DELETE for orig and waits for the kernel ACK.
func (d *NetlinkDeleter) DeleteFlow(ctx context.Context, orig Tuple) error {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	seq := d.seq.Add(1)
	msg, err := BuildDeleteMessage(orig, seq)
	if err != nil {
		return err
	}
	fd, err := openSocket(0, 0, recvTimeout)
	if err != nil {
		return fmt.Errorf("open ctnetlink request socket: %w", err)
	}
	defer syscall.Close(fd)
	// The kernel addresses the ACK header to our autobound local port ID.
	var localPort uint32
	if sa, err := syscall.Getsockname(fd); err == nil {
		if nl, ok := sa.(*syscall.SockaddrNetlink); ok {
			localPort = nl.Pid
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := syscall.Sendto(fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fmt.Errorf("send IPCTNL_MSG_CT_DELETE: %w", err)
	}
	buf := make([]byte, 8192)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, from, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
				continue
			}
			return fmt.Errorf("recv IPCTNL_MSG_CT_DELETE ack: %w", err)
		}
		if sa, ok := from.(*syscall.SockaddrNetlink); !ok || sa.Pid != 0 {
			continue // only the kernel may acknowledge the request
		}
		if done, err := ParseDeleteAck(buf[:n], seq, localPort); done {
			return err
		}
	}
}
