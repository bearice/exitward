package neigh

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
)

// Linux NETLINK_ROUTE neighbor constants (RFC 3549 / linux/rtnetlink.h / linux/neighbour.h).
const (
	nlmsgHdrLen = 16
	ndmsgLen    = 12
	rtattrLen   = 4

	nlmsgNoop  = 1
	nlmsgError = 2
	nlmsgDone  = 3

	nlmFRequest = 0x0001
	nlmFRoot    = 0x0100
	nlmFMatch   = 0x0200
	nlmFDump    = nlmFRoot | nlmFMatch

	rtmNewNeigh = 28
	rtmDelNeigh = 29
	rtmGetNeigh = 30

	rtmGrpNeigh = 0x4 // 1 << (RTNLGRP_NEIGH(3) - 1)

	afUnspec = 0
	afInet   = 2
	afInet6  = 10

	ndaDst    = 1
	ndaLLAddr = 2

	nudReachable = 0x02
	nudStale     = 0x04
	nudDelay     = 0x08
	nudProbe     = 0x10
	nudPermanent = 0x80
)

type ifaceResolver func(ifIndex int) string

func align4(n int) int {
	return (n + 3) &^ 3
}

// buildGetNeighRequest encodes an RTM_GETNEIGH dump request for AF_UNSPEC (IPv4 + IPv6).
func buildGetNeighRequest(seq uint32) []byte {
	buf := make([]byte, nlmsgHdrLen+ndmsgLen)
	binary.NativeEndian.PutUint32(buf[0:4], uint32(len(buf)))
	binary.NativeEndian.PutUint16(buf[4:6], rtmGetNeigh)
	binary.NativeEndian.PutUint16(buf[6:8], nlmFRequest|nlmFDump)
	binary.NativeEndian.PutUint32(buf[8:12], seq)
	binary.NativeEndian.PutUint32(buf[12:16], 0)
	buf[16] = afUnspec
	return buf
}

// parseNetlinkMessages decodes one or more netlink messages from raw bytes.
// It returns active RTM_NEWNEIGH entries, whether NLMSG_DONE was seen, and any NLMSG_ERROR errno.
func parseNetlinkMessages(raw []byte, resolveIface ifaceResolver) (entries []Entry, done bool, nlErrno int32) {
	offset := 0
	for offset+nlmsgHdrLen <= len(raw) {
		msgLen := int(binary.NativeEndian.Uint32(raw[offset : offset+4]))
		msgType := binary.NativeEndian.Uint16(raw[offset+4 : offset+6])
		if msgLen < nlmsgHdrLen || offset+msgLen > len(raw) {
			break
		}
		payload := raw[offset+nlmsgHdrLen : offset+msgLen]
		offset += align4(msgLen)

		switch msgType {
		case nlmsgNoop:
			continue
		case nlmsgDone:
			done = true
			return entries, done, nlErrno
		case nlmsgError:
			if len(payload) >= 4 {
				code := int32(binary.NativeEndian.Uint32(payload[0:4]))
				if code < 0 {
					nlErrno = -code
				}
			}
			done = true
			return entries, done, nlErrno
		case rtmNewNeigh:
			if entry, ok := parseNDMsg(payload, resolveIface); ok {
				entries = append(entries, entry)
			}
		}
	}
	return entries, done, nlErrno
}

func parseNDMsg(payload []byte, resolveIface ifaceResolver) (Entry, bool) {
	if len(payload) < ndmsgLen {
		return Entry{}, false
	}
	family := payload[0]
	if family != afInet && family != afInet6 {
		return Entry{}, false
	}
	ifIndex := int(int32(binary.NativeEndian.Uint32(payload[4:8])))
	state := binary.NativeEndian.Uint16(payload[8:10])
	stateName := nudStateName(state)
	if stateName == "" {
		return Entry{}, false
	}

	var ipAddr netip.Addr
	var hasIP bool
	var macStr string

	attrOff := ndmsgLen
	for attrOff+rtattrLen <= len(payload) {
		attrLen := int(binary.NativeEndian.Uint16(payload[attrOff : attrOff+2]))
		attrType := binary.NativeEndian.Uint16(payload[attrOff+2:attrOff+4]) & 0x3fff
		if attrLen < rtattrLen || attrOff+attrLen > len(payload) {
			break
		}
		val := payload[attrOff+rtattrLen : attrOff+attrLen]
		attrOff += align4(attrLen)

		switch attrType {
		case ndaDst:
			if (family == afInet && len(val) == 4) || (family == afInet6 && len(val) == 16) {
				if addr, ok := netip.AddrFromSlice(val); ok {
					ipAddr = addr.Unmap()
					hasIP = true
				}
			}
		case ndaLLAddr:
			if len(val) >= 6 {
				if m, ok := NormalizeMAC(net.HardwareAddr(val).String()); ok {
					macStr = m
				}
			}
		}
	}

	if !hasIP || macStr == "" {
		return Entry{}, false
	}
	ifName := ""
	if resolveIface != nil && ifIndex > 0 {
		ifName = resolveIface(ifIndex)
	}
	return Entry{
		IP:        ipAddr.String(),
		MAC:       macStr,
		Interface: strings.TrimSpace(ifName),
		State:     stateName,
	}, true
}

func nudStateName(state uint16) string {
	switch {
	case state&nudPermanent != 0:
		return "PERMANENT"
	case state&nudReachable != 0:
		return "REACHABLE"
	case state&nudDelay != 0:
		return "DELAY"
	case state&nudProbe != 0:
		return "PROBE"
	case state&nudStale != 0:
		return "STALE"
	default:
		return ""
	}
}
