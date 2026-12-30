//go:build !linux

package nfthelper

import "net"

// GetPeerCred fails closed on platforms without SO_PEERCRED: every peer is
// rejected. The helper is Linux-only; tests inject a mock PeerCredFunc.
func GetPeerCred(net.Conn) (PeerCred, error) { return PeerCred{}, errPeerCredUnsupported }
