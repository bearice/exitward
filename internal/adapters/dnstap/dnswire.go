package dnstap

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Minimal DNS wire-format (RFC 1035) parser: header, first question, and
// answer-section A / AAAA / CNAME records. Compression pointers are followed
// with strict bounds (backward-only, hop limited); everything else is skipped.

// DNS RR types.
const (
	TypeA     = 1
	TypeNS    = 2
	TypeCNAME = 5
	TypeSOA   = 6
	TypePTR   = 12
	TypeMX    = 15
	TypeTXT   = 16
	TypeAAAA  = 28
	TypeSRV   = 33
	TypeSVCB  = 64
	TypeHTTPS = 65
	TypeANY   = 255
)

const classIN = 1

// MaxAnswers caps answer records kept per message (server default limit).
const MaxAnswers = 64

const (
	maxNameLen      = 255
	maxPointerHops  = 32
	maxRRsWalked    = 512
	dnsHeaderLength = 12
)

var errDNS = errors.New("dnstap: malformed dns message")

// RR is one decoded answer record of interest.
type RR struct {
	Name   string // owner, lowercase, no trailing dot
	Type   uint16
	TTL    uint32
	Addr   netip.Addr // A / AAAA
	Target string     // CNAME target
}

// DNSMessage is the decoded subset of a DNS message.
type DNSMessage struct {
	ID       uint16
	Response bool
	RCode    int
	QName    string
	QType    uint16
	QClass   uint16
	QDCount  int
	Answers  []RR
}

// ParseDNS decodes msg.
func ParseDNS(msg []byte) (*DNSMessage, error) {
	if len(msg) < dnsHeaderLength {
		return nil, fmt.Errorf("%w: short header", errDNS)
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	out := &DNSMessage{
		ID:       binary.BigEndian.Uint16(msg),
		Response: flags&0x8000 != 0,
		RCode:    int(flags & 0x000f),
	}
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	out.QDCount = qd
	off := dnsHeaderLength
	for i := 0; i < qd; i++ {
		name, next, err := readName(msg, off)
		if err != nil {
			return nil, err
		}
		if next+4 > len(msg) {
			return nil, fmt.Errorf("%w: truncated question", errDNS)
		}
		if i == 0 {
			out.QName = name
			out.QType = binary.BigEndian.Uint16(msg[next:])
			out.QClass = binary.BigEndian.Uint16(msg[next+2:])
		}
		off = next + 4
	}
	if an > maxRRsWalked {
		an = maxRRsWalked
	}
	for i := 0; i < an; i++ {
		name, next, err := readName(msg, off)
		if err != nil {
			return nil, err
		}
		if next+10 > len(msg) {
			return nil, fmt.Errorf("%w: truncated rr header", errDNS)
		}
		typ := binary.BigEndian.Uint16(msg[next:])
		class := binary.BigEndian.Uint16(msg[next+2:])
		ttl := binary.BigEndian.Uint32(msg[next+4:])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8:]))
		rdStart := next + 10
		if rdStart+rdlen > len(msg) {
			return nil, fmt.Errorf("%w: truncated rdata", errDNS)
		}
		rdata := msg[rdStart : rdStart+rdlen]
		off = rdStart + rdlen
		if class != classIN || len(out.Answers) >= MaxAnswers {
			continue
		}
		rr := RR{Name: name, Type: typ, TTL: ttl}
		switch typ {
		case TypeA:
			if len(rdata) != 4 {
				continue
			}
			rr.Addr = netip.AddrFrom4([4]byte(rdata))
		case TypeAAAA:
			if len(rdata) != 16 {
				continue
			}
			rr.Addr = netip.AddrFrom16([16]byte(rdata)).Unmap()
		case TypeCNAME:
			target, end, err := readName(msg, rdStart)
			if err != nil || end > rdStart+rdlen {
				continue
			}
			rr.Target = target
		default:
			continue
		}
		out.Answers = append(out.Answers, rr)
	}
	return out, nil
}

// readName decodes a (possibly compressed) domain name at off and returns it
// lowercase without the trailing dot plus the offset after the name.
func readName(msg []byte, off int) (string, int, error) {
	var sb strings.Builder
	end := -1
	hops := 0
	nameLen := 0
	pos := off
	for {
		if pos >= len(msg) {
			return "", 0, fmt.Errorf("%w: name overruns message", errDNS)
		}
		l := int(msg[pos])
		switch l & 0xc0 {
		case 0x00:
			if l == 0 {
				if end < 0 {
					end = pos + 1
				}
				return strings.ToLower(sb.String()), end, nil
			}
			if pos+1+l > len(msg) {
				return "", 0, fmt.Errorf("%w: label overruns message", errDNS)
			}
			nameLen += l + 1
			if nameLen > maxNameLen {
				return "", 0, fmt.Errorf("%w: name too long", errDNS)
			}
			if sb.Len() > 0 {
				sb.WriteByte('.')
			}
			for _, c := range msg[pos+1 : pos+1+l] {
				if c == '.' || c < 0x21 || c > 0x7e {
					// Keep the name printable and unambiguous; the server
					// normalizer rejects anything that is not a hostname.
					sb.WriteString(`\` + strconv.Itoa(int(c)))
					continue
				}
				sb.WriteByte(c)
			}
			pos += 1 + l
		case 0xc0:
			if pos+1 >= len(msg) {
				return "", 0, fmt.Errorf("%w: truncated pointer", errDNS)
			}
			ptr := int(binary.BigEndian.Uint16(msg[pos:]) & 0x3fff)
			if end < 0 {
				end = pos + 2
			}
			// Pointers must point strictly backward: no loops.
			if ptr >= pos {
				return "", 0, fmt.Errorf("%w: forward compression pointer", errDNS)
			}
			hops++
			if hops > maxPointerHops {
				return "", 0, fmt.Errorf("%w: too many compression pointers", errDNS)
			}
			pos = ptr
		default:
			return "", 0, fmt.Errorf("%w: unsupported label type", errDNS)
		}
	}
}

// RCodeString maps an RCODE to its mnemonic.
func RCodeString(rc int) string {
	switch rc {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	}
	return "RCODE" + strconv.Itoa(rc)
}

// TypeString maps an RR type to its mnemonic.
func TypeString(t uint16) string {
	switch t {
	case TypeA:
		return "A"
	case TypeNS:
		return "NS"
	case TypeCNAME:
		return "CNAME"
	case TypeSOA:
		return "SOA"
	case TypePTR:
		return "PTR"
	case TypeMX:
		return "MX"
	case TypeTXT:
		return "TXT"
	case TypeAAAA:
		return "AAAA"
	case TypeSRV:
		return "SRV"
	case TypeSVCB:
		return "SVCB"
	case TypeHTTPS:
		return "HTTPS"
	case TypeANY:
		return "ANY"
	}
	return "TYPE" + strconv.Itoa(int(t))
}

// ---------------------------------------------------------------- builder

// BuildDNSResponse assembles an uncompressed DNS response (tests/tooling).
func BuildDNSResponse(id uint16, rcode int, qname string, qtype uint16, answers []RR) []byte {
	b := make([]byte, dnsHeaderLength)
	binary.BigEndian.PutUint16(b, id)
	binary.BigEndian.PutUint16(b[2:], 0x8180|uint16(rcode&0xf))
	binary.BigEndian.PutUint16(b[4:], 1)
	binary.BigEndian.PutUint16(b[6:], uint16(len(answers)))
	b = appendName(b, qname)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, classIN)
	for _, rr := range answers {
		b = appendName(b, rr.Name)
		b = binary.BigEndian.AppendUint16(b, rr.Type)
		b = binary.BigEndian.AppendUint16(b, classIN)
		b = binary.BigEndian.AppendUint32(b, rr.TTL)
		var rdata []byte
		switch rr.Type {
		case TypeA:
			a4 := rr.Addr.As4()
			rdata = a4[:]
		case TypeAAAA:
			a16 := rr.Addr.As16()
			rdata = a16[:]
		case TypeCNAME:
			rdata = appendName(nil, rr.Target)
		}
		b = binary.BigEndian.AppendUint16(b, uint16(len(rdata)))
		b = append(b, rdata...)
	}
	return b
}

func appendName(b []byte, name string) []byte {
	name = strings.TrimSuffix(name, ".")
	if name != "" {
		for _, label := range strings.Split(name, ".") {
			b = append(b, byte(len(label)))
			b = append(b, label...)
		}
	}
	return append(b, 0)
}
