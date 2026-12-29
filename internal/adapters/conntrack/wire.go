package conntrack

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"syscall"
	"time"
)

// Linux NETLINK_NETFILTER / ctnetlink constants
// (linux/netlink.h, linux/netfilter/nfnetlink.h,
// linux/netfilter/nfnetlink_conntrack.h, linux/netfilter/nf_conntrack_tcp.h).
//
// Netlink and nfgenmsg headers plus nlattr headers use host byte order; all
// ctnetlink attribute payloads (addresses, ports, counters, ids, marks,
// timestamps) use network (big-endian) byte order.
const (
	nlmsgHdrLen  = 16
	nfgenmsgLen  = 4
	nlattrHdrLen = 4

	nlmsgNoop    = 1
	nlmsgError   = 2
	nlmsgDone    = 3
	nlmsgOverrun = 4

	nlmFRequest = 0x0001
	nlmFAck     = 0x0004

	nlaFNested    = 0x8000
	nlaFNetByteor = 0x4000
	nlaTypeMask   = 0x3fff

	nfnetlinkV0 = 0

	nfnlSubsysCTNetlink = 1

	ipctnlMsgCTNew    = 0
	ipctnlMsgCTGet    = 1
	ipctnlMsgCTDelete = 2

	// Multicast group numbers (enum nfnetlink_groups) and their legacy
	// sockaddr_nl bind bitmask (1 << (group - 1)).
	nfnlgrpConntrackNew     = 1
	nfnlgrpConntrackUpdate  = 2
	nfnlgrpConntrackDestroy = 3

	groupMaskNew     = 1 << (nfnlgrpConntrackNew - 1)
	groupMaskDestroy = 1 << (nfnlgrpConntrackDestroy - 1)

	afInet  = 2
	afInet6 = 10

	// enum ctattr_type
	ctaTupleOrig     = 1
	ctaTupleReply    = 2
	ctaStatus        = 3
	ctaProtoinfo     = 4
	ctaMark          = 8
	ctaCountersOrig  = 9
	ctaCountersReply = 10
	ctaID            = 12
	ctaTimestamp     = 20

	// enum ctattr_tuple
	ctaTupleIP    = 1
	ctaTupleProto = 2

	// enum ctattr_ip
	ctaIPV4Src = 1
	ctaIPV4Dst = 2
	ctaIPV6Src = 3
	ctaIPV6Dst = 4

	// enum ctattr_l4proto
	ctaProtoNum     = 1
	ctaProtoSrcPort = 2
	ctaProtoDstPort = 3

	// enum ctattr_protoinfo / ctattr_protoinfo_tcp
	ctaProtoinfoTCP      = 1
	ctaProtoinfoTCPState = 1

	// enum ctattr_counters
	ctaCountersPackets   = 1
	ctaCountersBytes     = 2
	ctaCounters32Packets = 3
	ctaCounters32Bytes   = 4

	// enum ctattr_tstamp
	ctaTimestampStart = 1
	ctaTimestampStop  = 2

	// enum ip_conntrack_status bits
	ipsSrcNAT = 1 << 4
	ipsDstNAT = 1 << 5
)

// IP protocol numbers used for L4 naming and port handling.
const (
	ProtoICMP    = 1
	ProtoTCP     = 6
	ProtoUDP     = 17
	ProtoDCCP    = 33
	ProtoGRE     = 47
	ProtoICMPv6  = 58
	ProtoSCTP    = 132
	ProtoUDPLite = 136
)

// MsgType distinguishes conntrack event kinds.
type MsgType uint8

const (
	MsgNew     MsgType = ipctnlMsgCTNew
	MsgDestroy MsgType = ipctnlMsgCTDelete
)

func (m MsgType) String() string {
	switch m {
	case MsgNew:
		return "new"
	case MsgDestroy:
		return "destroy"
	default:
		return "msg-" + strconv.Itoa(int(m))
	}
}

// Tuple is one direction of a conntrack entry (CTA_TUPLE_ORIG / CTA_TUPLE_REPLY).
type Tuple struct {
	Proto   uint8
	Src     netip.Addr
	Dst     netip.Addr
	SrcPort uint16
	DstPort uint16
}

// Valid reports whether both endpoints were present and share a family.
func (t Tuple) Valid() bool {
	return t.Src.IsValid() && t.Dst.IsValid() && t.Src.Is4() == t.Dst.Is4()
}

// Counters are per-direction packet/byte totals (requires net.netfilter.nf_conntrack_acct=1).
type Counters struct {
	Packets uint64
	Bytes   uint64
}

// Flow is one parsed ctnetlink NEW or DESTROY message.
type Flow struct {
	Type          MsgType
	Family        uint8
	ID            uint32
	HasID         bool
	Orig          Tuple
	Reply         Tuple
	OrigCounters  Counters
	ReplyCounters Counters
	HasCounters   bool
	Status        uint32
	Mark          uint32
	TCPState      uint8
	HasTCPState   bool
	// Start/Stop come from CTA_TIMESTAMP (requires net.netfilter.nf_conntrack_timestamp=1).
	Start time.Time
	Stop  time.Time
}

// NATTranslated reports whether the reply tuple differs from the exact
// inverse of the original tuple, i.e. SNAT/masquerade or DNAT rewrote an
// address or port. The IPS_SRC_NAT / IPS_DST_NAT status bits are honored too.
func (f Flow) NATTranslated() bool {
	if f.Status&(ipsSrcNAT|ipsDstNAT) != 0 {
		return true
	}
	if !f.Orig.Valid() || !f.Reply.Valid() {
		return false
	}
	return f.Reply.Src != f.Orig.Dst || f.Reply.Dst != f.Orig.Src ||
		f.Reply.SrcPort != f.Orig.DstPort || f.Reply.DstPort != f.Orig.SrcPort
}

// PreNATSource is the authoritative initiator endpoint (original tuple source).
func (f Flow) PreNATSource() (netip.Addr, uint16) {
	return f.Orig.Src, f.Orig.SrcPort
}

// PostNATDestination is the real responder endpoint after any DNAT: the
// reply tuple's source. It equals the original destination when no DNAT applied.
func (f Flow) PostNATDestination() (netip.Addr, uint16) {
	if f.Reply.Valid() {
		return f.Reply.Src, f.Reply.SrcPort
	}
	return f.Orig.Dst, f.Orig.DstPort
}

// TCPStateName maps Linux enum tcp_conntrack values to their names.
func TCPStateName(s uint8) string {
	switch s {
	case 0:
		return "NONE"
	case 1:
		return "SYN_SENT"
	case 2:
		return "SYN_RECV"
	case 3:
		return "ESTABLISHED"
	case 4:
		return "FIN_WAIT"
	case 5:
		return "CLOSE_WAIT"
	case 6:
		return "LAST_ACK"
	case 7:
		return "TIME_WAIT"
	case 8:
		return "CLOSE"
	case 9:
		return "SYN_SENT2" // formerly TCP_CONNTRACK_LISTEN
	default:
		return "UNKNOWN_" + strconv.Itoa(int(s))
	}
}

// ProtoName returns the lowercase L4 protocol name used in FlowSummary.L4Proto.
func ProtoName(p uint8) string {
	switch p {
	case ProtoTCP:
		return "tcp"
	case ProtoUDP:
		return "udp"
	case ProtoICMP:
		return "icmp"
	case ProtoICMPv6:
		return "icmpv6"
	case ProtoSCTP:
		return "sctp"
	case ProtoUDPLite:
		return "udplite"
	case ProtoDCCP:
		return "dccp"
	case ProtoGRE:
		return "gre"
	default:
		return strconv.Itoa(int(p))
	}
}

func hasPorts(p uint8) bool {
	switch p {
	case ProtoTCP, ProtoUDP, ProtoSCTP, ProtoUDPLite, ProtoDCCP:
		return true
	}
	return false
}

func align4(n int) int { return (n + 3) &^ 3 }

// ErrTruncated reports a malformed or truncated netlink frame.
var ErrTruncated = errors.New("conntrack: truncated netlink message")

// ParseResult summarizes one netlink datagram.
type ParseResult struct {
	Flows []Flow
	// Errno is the positive errno from an NLMSG_ERROR payload (0 = ACK/none).
	Errno int32
	// SawError is true when an NLMSG_ERROR (including a zero-errno ACK) was seen.
	SawError bool
	// ErrSeq is the sequence number carried by the NLMSG_ERROR header.
	ErrSeq uint32
	Done   bool
	// Malformed counts messages that were skipped because they failed to parse.
	Malformed int
}

// ParseMessages decodes every netlink message in one datagram, returning
// ctnetlink NEW/DESTROY flows. Messages from other subsystems or with other
// ctnetlink types are ignored; malformed ctnetlink messages are counted and skipped.
func ParseMessages(raw []byte) ParseResult {
	var res ParseResult
	off := 0
	for off+nlmsgHdrLen <= len(raw) {
		msgLen := int(binary.NativeEndian.Uint32(raw[off : off+4]))
		msgType := binary.NativeEndian.Uint16(raw[off+4 : off+6])
		seq := binary.NativeEndian.Uint32(raw[off+8 : off+12])
		if msgLen < nlmsgHdrLen || off+msgLen > len(raw) {
			res.Malformed++
			break
		}
		payload := raw[off+nlmsgHdrLen : off+msgLen]
		off += align4(msgLen)

		switch msgType {
		case nlmsgNoop, nlmsgOverrun:
			continue
		case nlmsgDone:
			res.Done = true
			continue
		case nlmsgError:
			res.SawError = true
			res.ErrSeq = seq
			if len(payload) >= 4 {
				if code := int32(binary.NativeEndian.Uint32(payload[0:4])); code < 0 {
					res.Errno = -code
				}
			}
			continue
		}
		if msgType>>8 != nfnlSubsysCTNetlink {
			continue
		}
		ct := MsgType(msgType & 0xff)
		if ct != MsgNew && ct != MsgDestroy {
			continue
		}
		f, err := parseFlow(ct, payload)
		if err != nil {
			res.Malformed++
			continue
		}
		res.Flows = append(res.Flows, f)
	}
	return res
}

type nlattr struct {
	typ uint16
	val []byte
}

// parseAttrs walks a flat nlattr list. Trailing bytes shorter than an
// attribute header are ignored; an attribute whose length overruns the
// buffer is an error.
func parseAttrs(b []byte, fn func(a nlattr) error) error {
	off := 0
	for off+nlattrHdrLen <= len(b) {
		l := int(binary.NativeEndian.Uint16(b[off : off+2]))
		t := binary.NativeEndian.Uint16(b[off+2:off+4]) & nlaTypeMask
		if l < nlattrHdrLen || off+l > len(b) {
			return ErrTruncated
		}
		if err := fn(nlattr{typ: t, val: b[off+nlattrHdrLen : off+l]}); err != nil {
			return err
		}
		off += align4(l)
	}
	return nil
}

func be16(b []byte) (uint16, error) {
	if len(b) < 2 {
		return 0, ErrTruncated
	}
	return binary.BigEndian.Uint16(b), nil
}

func be32(b []byte) (uint32, error) {
	if len(b) < 4 {
		return 0, ErrTruncated
	}
	return binary.BigEndian.Uint32(b), nil
}

func be64(b []byte) (uint64, error) {
	if len(b) < 8 {
		return 0, ErrTruncated
	}
	return binary.BigEndian.Uint64(b), nil
}

func parseFlow(ct MsgType, payload []byte) (Flow, error) {
	if len(payload) < nfgenmsgLen {
		return Flow{}, ErrTruncated
	}
	f := Flow{Type: ct, Family: payload[0]}
	err := parseAttrs(payload[nfgenmsgLen:], func(a nlattr) error {
		var err error
		switch a.typ {
		case ctaTupleOrig:
			f.Orig, err = parseTuple(a.val)
		case ctaTupleReply:
			f.Reply, err = parseTuple(a.val)
		case ctaStatus:
			f.Status, err = be32(a.val)
		case ctaMark:
			f.Mark, err = be32(a.val)
		case ctaID:
			f.ID, err = be32(a.val)
			f.HasID = err == nil
		case ctaCountersOrig:
			f.OrigCounters, err = parseCounters(a.val)
			f.HasCounters = f.HasCounters || err == nil
		case ctaCountersReply:
			f.ReplyCounters, err = parseCounters(a.val)
			f.HasCounters = f.HasCounters || err == nil
		case ctaProtoinfo:
			err = parseAttrs(a.val, func(p nlattr) error {
				if p.typ != ctaProtoinfoTCP {
					return nil
				}
				return parseAttrs(p.val, func(t nlattr) error {
					if t.typ == ctaProtoinfoTCPState && len(t.val) >= 1 {
						f.TCPState = t.val[0]
						f.HasTCPState = true
					}
					return nil
				})
			})
		case ctaTimestamp:
			err = parseAttrs(a.val, func(t nlattr) error {
				// Only the known start/stop attributes carry a 64-bit value.
				// CTA_TIMESTAMP_PAD (an empty alignment attribute emitted by
				// nla_put_64bit on some builds) and future/unknown types are
				// ignored rather than discarding an otherwise valid flow.
				if t.typ != ctaTimestampStart && t.typ != ctaTimestampStop {
					return nil
				}
				v, err := be64(t.val)
				if err != nil {
					return err
				}
				if v > 0 {
					if t.typ == ctaTimestampStart {
						f.Start = time.Unix(0, int64(v)).UTC()
					} else {
						f.Stop = time.Unix(0, int64(v)).UTC()
					}
				}
				return nil
			})
		}
		return err
	})
	if err != nil {
		return Flow{}, err
	}
	if !f.Orig.Valid() {
		return Flow{}, fmt.Errorf("conntrack: missing or invalid original tuple")
	}
	return f, nil
}

func parseTuple(b []byte) (Tuple, error) {
	var t Tuple
	err := parseAttrs(b, func(a nlattr) error {
		switch a.typ {
		case ctaTupleIP:
			return parseAttrs(a.val, func(ip nlattr) error {
				switch ip.typ {
				case ctaIPV4Src, ctaIPV4Dst:
					if len(ip.val) != 4 {
						return ErrTruncated
					}
					addr := netip.AddrFrom4([4]byte(ip.val))
					if ip.typ == ctaIPV4Src {
						t.Src = addr
					} else {
						t.Dst = addr
					}
				case ctaIPV6Src, ctaIPV6Dst:
					if len(ip.val) != 16 {
						return ErrTruncated
					}
					addr := netip.AddrFrom16([16]byte(ip.val))
					if ip.typ == ctaIPV6Src {
						t.Src = addr
					} else {
						t.Dst = addr
					}
				}
				return nil
			})
		case ctaTupleProto:
			return parseAttrs(a.val, func(p nlattr) error {
				var err error
				switch p.typ {
				case ctaProtoNum:
					if len(p.val) < 1 {
						return ErrTruncated
					}
					t.Proto = p.val[0]
				case ctaProtoSrcPort:
					t.SrcPort, err = be16(p.val)
				case ctaProtoDstPort:
					t.DstPort, err = be16(p.val)
				}
				return err
			})
		}
		return nil
	})
	return t, err
}

func parseCounters(b []byte) (Counters, error) {
	var c Counters
	var have64Pkts, have64Bytes bool
	err := parseAttrs(b, func(a nlattr) error {
		switch a.typ {
		case ctaCountersPackets:
			v, err := be64(a.val)
			if err != nil {
				return err
			}
			c.Packets, have64Pkts = v, true
		case ctaCountersBytes:
			v, err := be64(a.val)
			if err != nil {
				return err
			}
			c.Bytes, have64Bytes = v, true
		case ctaCounters32Packets:
			v, err := be32(a.val)
			if err != nil {
				return err
			}
			if !have64Pkts {
				c.Packets = uint64(v)
			}
		case ctaCounters32Bytes:
			v, err := be32(a.val)
			if err != nil {
				return err
			}
			if !have64Bytes {
				c.Bytes = uint64(v)
			}
		}
		return nil
	})
	return c, err
}

// ---------------------------------------------------------------------------
// Encoder (shared by tests and the Phase 3 IPCTNL_MSG_CT_DELETE path).

type attrBuilder struct{ b []byte }

func (ab *attrBuilder) put(typ uint16, val []byte) {
	l := nlattrHdrLen + len(val)
	start := len(ab.b)
	ab.b = append(ab.b, make([]byte, align4(l))...)
	binary.NativeEndian.PutUint16(ab.b[start:start+2], uint16(l))
	binary.NativeEndian.PutUint16(ab.b[start+2:start+4], typ)
	copy(ab.b[start+nlattrHdrLen:], val)
}

func (ab *attrBuilder) nested(typ uint16, fn func(inner *attrBuilder)) {
	var inner attrBuilder
	fn(&inner)
	ab.put(typ|nlaFNested, inner.b)
}

func (ab *attrBuilder) u8(typ uint16, v uint8) { ab.put(typ, []byte{v}) }

func (ab *attrBuilder) be16(typ uint16, v uint16) {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	ab.put(typ, b[:])
}

func (ab *attrBuilder) be32(typ uint16, v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	ab.put(typ, b[:])
}

func (ab *attrBuilder) be64(typ uint16, v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	ab.put(typ, b[:])
}

func (ab *attrBuilder) tuple(typ uint16, t Tuple) {
	ab.nested(typ, func(tb *attrBuilder) {
		tb.nested(ctaTupleIP, func(ip *attrBuilder) {
			if t.Src.Is4() {
				s, d := t.Src.As4(), t.Dst.As4()
				ip.put(ctaIPV4Src, s[:])
				ip.put(ctaIPV4Dst, d[:])
			} else {
				s, d := t.Src.As16(), t.Dst.As16()
				ip.put(ctaIPV6Src, s[:])
				ip.put(ctaIPV6Dst, d[:])
			}
		})
		tb.nested(ctaTupleProto, func(p *attrBuilder) {
			p.u8(ctaProtoNum, t.Proto)
			if hasPorts(t.Proto) {
				p.be16(ctaProtoSrcPort, t.SrcPort)
				p.be16(ctaProtoDstPort, t.DstPort)
			}
		})
	})
}

func buildCTMessage(msg uint8, flags uint16, seq uint32, family uint8, attrs []byte) []byte {
	total := nlmsgHdrLen + nfgenmsgLen + len(attrs)
	out := make([]byte, total)
	binary.NativeEndian.PutUint32(out[0:4], uint32(total))
	binary.NativeEndian.PutUint16(out[4:6], uint16(nfnlSubsysCTNetlink)<<8|uint16(msg))
	binary.NativeEndian.PutUint16(out[6:8], flags)
	binary.NativeEndian.PutUint32(out[8:12], seq)
	binary.NativeEndian.PutUint32(out[12:16], 0)
	out[16] = family
	out[17] = nfnetlinkV0
	binary.BigEndian.PutUint16(out[18:20], 0) // res_id
	copy(out[nlmsgHdrLen+nfgenmsgLen:], attrs)
	return out
}

// ErrUnsupportedTuple is returned for tuples the delete encoder cannot express.
var ErrUnsupportedTuple = errors.New("conntrack: unsupported tuple for delete")

// BuildDeleteMessage encodes an IPCTNL_MSG_CT_DELETE request
// (NLM_F_REQUEST|NLM_F_ACK) that removes the conntrack entry whose original
// tuple equals orig. Only port-based protocols (TCP/UDP/SCTP/UDP-Lite/DCCP)
// are supported; ICMP entries would also need id/type/code attributes.
func BuildDeleteMessage(orig Tuple, seq uint32) ([]byte, error) {
	orig.Src, orig.Dst = orig.Src.Unmap(), orig.Dst.Unmap()
	if !orig.Valid() {
		return nil, fmt.Errorf("%w: invalid or mixed-family addresses", ErrUnsupportedTuple)
	}
	if !hasPorts(orig.Proto) {
		return nil, fmt.Errorf("%w: protocol %s", ErrUnsupportedTuple, ProtoName(orig.Proto))
	}
	family := uint8(afInet6)
	if orig.Src.Is4() {
		family = afInet
	}
	var ab attrBuilder
	ab.tuple(ctaTupleOrig, orig)
	return buildCTMessage(ipctnlMsgCTDelete, nlmFRequest|nlmFAck, seq, family, ab.b), nil
}

// ParseDeleteAck inspects a reply datagram for the NLMSG_ERROR acknowledging
// request seq. done is false when the datagram holds no matching ack. A
// zero errno is success; ENOENT maps to ErrNotFound.
//
// Parsing is strict: a matching message must carry a complete struct
// nlmsgerr (errno plus the echoed request header). A truncated or malformed
// matching reply, or a malformed datagram, completes with an error instead of
// being treated as success.
//
// Linux netlink_ack addresses the reply header to the requester, so its
// nlmsg_pid is the request socket's local port ID (localPort), not 0; a
// header pid of 0 is also accepted. Any other pid belongs to a different
// socket and is ignored. Kernel origin itself is authenticated by the caller
// from the datagram's source address (nl_pid 0).
func ParseDeleteAck(raw []byte, seq, localPort uint32) (done bool, err error) {
	off := 0
	for off < len(raw) {
		if off+nlmsgHdrLen > len(raw) {
			return false, nil
		}
		msgLen := int(binary.NativeEndian.Uint32(raw[off : off+4]))
		msgType := binary.NativeEndian.Uint16(raw[off+4 : off+6])
		msgSeq := binary.NativeEndian.Uint32(raw[off+8 : off+12])
		msgPid := binary.NativeEndian.Uint32(raw[off+12 : off+16])
		if msgLen < nlmsgHdrLen || off+msgLen > len(raw) {
			if msgSeq == seq {
				return true, fmt.Errorf("conntrack: truncated IPCTNL_MSG_CT_DELETE reply")
			}
			return false, nil
		}
		payload := raw[off+nlmsgHdrLen : off+msgLen]
		off += align4(msgLen)
		if msgType != nlmsgError || msgSeq != seq {
			continue
		}
		if msgPid != localPort && msgPid != 0 {
			// Addressed to another netlink socket: not our ack.
			continue
		}
		if len(payload) < 4+nlmsgHdrLen {
			return true, fmt.Errorf("conntrack: truncated IPCTNL_MSG_CT_DELETE ack (%d bytes)", len(payload))
		}
		code := int32(binary.NativeEndian.Uint32(payload[0:4]))
		if code > 0 {
			return true, fmt.Errorf("conntrack: malformed IPCTNL_MSG_CT_DELETE ack errno %d", code)
		}
		if echoed := binary.NativeEndian.Uint32(payload[4+8 : 4+12]); echoed != seq {
			return true, fmt.Errorf("conntrack: IPCTNL_MSG_CT_DELETE ack echoes seq %d, want %d", echoed, seq)
		}
		switch errno := -code; errno {
		case 0:
			return true, nil
		case int32(syscall.ENOENT):
			return true, ErrNotFound
		default:
			return true, fmt.Errorf("conntrack: IPCTNL_MSG_CT_DELETE failed: %w", syscall.Errno(errno))
		}
	}
	return false, nil
}
