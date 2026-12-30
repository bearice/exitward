//go:build !linux

package nfthelper

import (
	"errors"
	"net"
	"testing"
)

func TestGetPeerCredFailsClosedOffLinux(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, err := GetPeerCred(a); !errors.Is(err, errPeerCredUnsupported) {
		t.Fatalf("non-linux peer cred must fail closed, got %v", err)
	}
}
