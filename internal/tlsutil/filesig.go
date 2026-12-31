// Package tlsutil provides the optional native TLS between exitward-agent and
// exitward-server: a server certificate that follows renewals on disk, and an
// agent HTTP client that verifies the server and follows a rotating CA file.
//
// Neither side sets tls.Config.CurvePreferences, so Go's default key
// exchange (which offers the X25519MLKEM768 post-quantum hybrid first) stays
// in effect.
package tlsutil

import (
	"os"
	"time"
)

// fullReloadEvery forces a re-read even when stat reports no change, so a
// replacement with identical size and mtime is still picked up eventually.
const fullReloadEvery = 5 * time.Minute

// errLogEvery repeats an unchanged reload error at most this often.
const errLogEvery = 5 * time.Minute

// fileSig identifies the file a path resolves to (following symlinks, so a
// symlink swap counts as a change) and its size and modification time.
type fileSig struct {
	fi os.FileInfo
}

func statSig(path string) (fileSig, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return fileSig{}, err
	}
	return fileSig{fi: fi}, nil
}

func (a fileSig) same(b fileSig) bool {
	if a.fi == nil || b.fi == nil {
		return false
	}
	return os.SameFile(a.fi, b.fi) && a.fi.Size() == b.fi.Size() && a.fi.ModTime().Equal(b.fi.ModTime())
}

// lowRemaining reports whether less than a sixth of the certificate's
// lifetime remains (15 days of a 90-day ACME certificate). ACME clients
// normally renew with a third of the lifetime left, so reaching this point
// means renewal is failing.
func lowRemaining(notBefore, notAfter, now time.Time) bool {
	life := notAfter.Sub(notBefore)
	if life <= 0 {
		return true
	}
	return notAfter.Sub(now) < life/6
}
