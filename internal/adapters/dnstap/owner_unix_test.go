//go:build unix

package dnstap

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestStaleSocketOwnedByOtherUIDNotRemoved covers L4: a refused (stale)
// socket owned by a different effective UID is never unlinked, a regular
// file is never unlinked, and our own stale socket is still replaced.
func TestStaleSocketOwnedByOtherUIDNotRemoved(t *testing.T) {
	dir := shortSockDir(t)
	path := filepath.Join(dir, "o.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = ln.Close()

	real := geteuid
	geteuid = func() int { return real() + 1 }
	r := newTestReceiver(t, "unix://"+path)
	err = r.Listen()
	geteuid = real
	if err == nil || !strings.Contains(err.Error(), "owned by uid") {
		t.Fatalf("foreign-owned stale socket: err=%v, want ownership refusal", err)
	}
	if fi, err := os.Lstat(path); err != nil || fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("foreign-owned socket was unlinked: %v", err)
	}

	r2 := newTestReceiver(t, "unix://"+path)
	if err := r2.Listen(); err != nil {
		t.Fatalf("own stale socket must be replaced: %v", err)
	}
	r2.Close()

	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := newTestReceiver(t, "unix://"+plain).Listen(); err == nil {
		t.Fatal("regular file must not be replaced")
	}
	if _, err := os.Stat(plain); err != nil {
		t.Fatalf("regular file removed: %v", err)
	}
}
