//go:build !unix

package dnstap

import (
	"fmt"
	"os"
)

// verifySocketOwner cannot verify ownership on this platform, so an existing
// socket file is never removed automatically.
func verifySocketOwner(path string, _ os.FileInfo) error {
	return fmt.Errorf("dnstap: cannot verify ownership of %s on this platform; remove it manually", path)
}
