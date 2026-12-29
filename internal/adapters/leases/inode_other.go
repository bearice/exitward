//go:build !unix

package leases

import "os"

func inodeOf(os.FileInfo) uint64 { return 0 }
