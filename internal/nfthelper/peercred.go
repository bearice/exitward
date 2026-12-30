package nfthelper

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
)

// PeerCred is the kernel-attested identity of a Unix socket peer.
type PeerCred struct {
	UID uint32
	GID uint32
	PID int32
}

// PeerCredFunc extracts kernel peer credentials from an accepted connection.
type PeerCredFunc func(net.Conn) (PeerCred, error)

var errPeerCredUnsupported = errors.New("SO_PEERCRED is not supported on this platform")

// AuthorizePeer requires every configured constraint to hold.
func AuthorizePeer(c PeerCred, allowedUID, allowedGID *int) error {
	if allowedUID == nil && allowedGID == nil {
		return errors.New("no peer constraint configured")
	}
	if allowedUID != nil && int64(c.UID) != int64(*allowedUID) {
		return fmt.Errorf("peer uid %d not allowed", c.UID)
	}
	if allowedGID != nil && int64(c.GID) != int64(*allowedGID) {
		return fmt.Errorf("peer gid %d not allowed", c.GID)
	}
	return nil
}

// authListener rejects unauthorized peers at accept time, before any byte of
// the request is read.
type authListener struct {
	net.Listener
	cred   PeerCredFunc
	allow  func(PeerCred) error
	logger *slog.Logger
}

// NewAuthListener wraps l so only peers passing allow are handed to the server.
func NewAuthListener(l net.Listener, cred PeerCredFunc, allow func(PeerCred) error, logger *slog.Logger) net.Listener {
	if logger == nil {
		logger = slog.Default()
	}
	return &authListener{Listener: l, cred: cred, allow: allow, logger: logger}
}

func (l *authListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		pc, err := l.cred(c)
		if err == nil {
			err = l.allow(pc)
		}
		if err != nil {
			l.logger.Warn("nft-helper rejected unix peer", "err", err, "uid", pc.UID, "gid", pc.GID, "pid", pc.PID)
			c.Close()
			continue
		}
		return c, nil
	}
}
