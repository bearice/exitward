//go:build linux

package nfthelper

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// TestGetPeerCredRealSyscall exercises the real SO_PEERCRED path.
func TestGetPeerCredRealSyscall(t *testing.T) {
	sock := filepath.Join(shortSocketDir(t), "p.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan PeerCred, 1)
	errs := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			errs <- err
			return
		}
		defer c.Close()
		pc, err := GetPeerCred(c)
		if err != nil {
			errs <- err
			return
		}
		done <- pc
	}()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case err := <-errs:
		t.Fatal(err)
	case pc := <-done:
		if int(pc.UID) != os.Getuid() || int(pc.GID) != os.Getgid() || int(pc.PID) != os.Getpid() {
			t.Fatalf("peer cred %+v does not match self uid=%d gid=%d pid=%d", pc, os.Getuid(), os.Getgid(), os.Getpid())
		}
		if AuthorizePeer(pc, intp(os.Getuid()), nil) != nil || AuthorizePeer(pc, intp(os.Getuid()+1), nil) == nil {
			t.Fatal("authorization against real credentials failed")
		}
	}
}
