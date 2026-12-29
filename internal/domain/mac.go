package domain

import (
	"net"
	"strings"
)

// NormalizeUnicastMAC is the single MAC validator shared by config, the
// correlator and the agent adapters: it accepts only 48-bit, unicast
// (I/G bit clear, so never multicast/broadcast), non-zero addresses and
// returns the lowercase colon form. Locally administered (randomized) unicast
// MACs are valid; each such address is its own identity.
func NormalizeUnicastMAC(raw string) (string, bool) {
	hw, err := net.ParseMAC(strings.TrimSpace(raw))
	if err != nil || len(hw) != 6 || hw[0]&0x01 != 0 {
		return "", false
	}
	for _, b := range hw {
		if b != 0 {
			return strings.ToLower(hw.String()), true
		}
	}
	return "", false
}
