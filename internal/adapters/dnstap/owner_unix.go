//go:build unix

package dnstap

import (
	"fmt"
	"os"
	"syscall"
)

// geteuid is the effective-UID source (replaceable in tests).
var geteuid = os.Geteuid

// verifySocketOwner refuses to treat path as removable unless fi (from
// os.Lstat) is a Unix socket owned by the current effective UID.
func verifySocketOwner(path string, fi os.FileInfo) error {
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("dnstap: %s exists and is not a socket", path)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("dnstap: cannot determine owner of %s; refusing to remove it", path)
	}
	if euid := geteuid(); int(st.Uid) != euid {
		return fmt.Errorf("dnstap: stale socket %s is owned by uid %d, not %d; refusing to remove it", path, st.Uid, euid)
	}
	return nil
}
