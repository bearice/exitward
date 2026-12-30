// Package proxy implements Exitward's unprivileged dual-stack TPROXY L7
// TLS-SNI proxy (Phase 3C). It never terminates TLS: it reads only the
// initial ClientHello record(s), validates SNI and destination, and replays
// the exact bytes read to a pinned, pre-validated upstream literal IP.
package proxy

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	// MaxClientHelloBytes bounds the reassembled ClientHello handshake
	// message (header included). Larger hellos are rejected, never buffered.
	MaxClientHelloBytes = 16 << 10
	// maxRecordPayload is the TLSPlaintext fragment limit (RFC 8446 §5.1).
	maxRecordPayload = 1 << 14
	recordHeaderLen  = 5
	// maxHelloRecords bounds fragmentation so record-header overhead (and the
	// raw replay buffer) stays bounded even for 1-byte fragments.
	maxHelloRecords = 64

	recordTypeHandshake        = 0x16
	handshakeTypeClientHello   = 0x01
	extServerName              = 0x0000
	extEncryptedClientHello    = 0xfe0d
	serverNameTypeHostName     = 0x00
	defaultHandshakeReadPeriod = 5 * time.Second
)

// ClientHello parse failures. Each maps to a stable deny_reason.
var (
	ErrNotTLS        = errors.New("not a TLS handshake record")
	ErrMalformed     = errors.New("malformed TLS ClientHello")
	ErrTruncated     = errors.New("truncated TLS ClientHello")
	ErrTooLarge      = errors.New("TLS ClientHello exceeds size limit")
	ErrMissingSNI    = errors.New("TLS ClientHello has no server_name")
	ErrMultipleSNI   = errors.New("TLS ClientHello has multiple server_name entries")
	ErrInvalidSNI    = errors.New("TLS ClientHello server_name is not a valid hostname")
	ErrIPLiteralSNI  = errors.New("TLS ClientHello server_name is an IP literal")
	ErrHelloTimeout  = errors.New("timed out reading TLS ClientHello")
	errTrailingBytes = errors.New("trailing bytes after TLS ClientHello")
)

// ClientHello is the strictly validated subset of a TLS ClientHello the
// proxy needs. Raw holds the exact record bytes read from the client.
type ClientHello struct {
	SNI          string // canonical lowercase ASCII hostname
	ECH          bool   // encrypted_client_hello (0xfe0d) present: SNI is the outer name
	LegacyVer    uint16
	RecordCount  int
	Raw          []byte
	handshakeLen int
}

// HelloReason maps a parse error to its telemetry deny_reason.
func HelloReason(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrNotTLS):
		return "not_tls"
	case errors.Is(err, ErrTooLarge):
		return "client_hello_too_large"
	case errors.Is(err, ErrTruncated):
		return "client_hello_truncated"
	case errors.Is(err, ErrMissingSNI):
		return "missing_sni"
	case errors.Is(err, ErrMultipleSNI):
		return "multiple_sni"
	case errors.Is(err, ErrIPLiteralSNI):
		return "ip_literal_sni"
	case errors.Is(err, ErrInvalidSNI):
		return "invalid_sni"
	case errors.Is(err, ErrHelloTimeout):
		return "client_hello_timeout"
	default:
		return "client_hello_malformed"
	}
}

// ReadClientHello reads exactly the TLS records carrying the first
// ClientHello from conn (never more), bounded by deadline and
// MaxClientHelloBytes. The returned ClientHello.Raw is byte-identical to
// what the client sent so it can be replayed upstream unmodified.
func ReadClientHello(conn net.Conn, timeout time.Duration) (*ClientHello, error) {
	if timeout <= 0 {
		timeout = defaultHandshakeReadPeriod
	}
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	defer conn.SetReadDeadline(time.Time{})

	var raw []byte
	var hs []byte
	need := -1 // total handshake bytes (header + body) once known
	records := 0
	for need < 0 || len(hs) < need {
		var hdr [recordHeaderLen]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return nil, readErr(err, records == 0 && len(raw) == 0)
		}
		if err := checkRecordHeader(hdr[:], records == 0); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint16(hdr[3:5]))
		if records >= maxHelloRecords || len(hs)+n > MaxClientHelloBytes+maxRecordPayload {
			return nil, ErrTooLarge
		}
		raw = append(raw, hdr[:]...)
		start := len(raw)
		raw = append(raw, make([]byte, n)...)
		if _, err := io.ReadFull(conn, raw[start:]); err != nil {
			return nil, readErr(err, false)
		}
		hs = append(hs, raw[start:]...)
		records++
		if need < 0 && len(hs) >= 4 {
			if hs[0] != handshakeTypeClientHello {
				return nil, ErrNotTLS
			}
			need = 4 + int(uint32(hs[1])<<16|uint32(hs[2])<<8|uint32(hs[3]))
			if need > MaxClientHelloBytes {
				return nil, ErrTooLarge
			}
		}
	}
	if len(hs) != need {
		// The final record carried bytes beyond the ClientHello (another
		// handshake message coalesced into it); refuse rather than guess.
		return nil, errTrailingWrap()
	}
	ch, err := parseHandshake(hs)
	if err != nil {
		return nil, err
	}
	ch.Raw = raw
	ch.RecordCount = records
	return ch, nil
}

func errTrailingWrap() error { return errors.Join(ErrMalformed, errTrailingBytes) }

func readErr(err error, first bool) error {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return ErrHelloTimeout
	}
	if first && errors.Is(err, io.EOF) {
		return ErrTruncated
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrTruncated
	}
	return err
}

func checkRecordHeader(hdr []byte, first bool) error {
	if hdr[0] != recordTypeHandshake {
		if first {
			return ErrNotTLS
		}
		return ErrMalformed
	}
	// Record-layer versions 0x0300..0x0304 (SSLv3 framing is used by some
	// clients for the first record; the hello itself is validated below).
	if hdr[1] != 0x03 || hdr[2] > 0x04 {
		if first {
			return ErrNotTLS
		}
		return ErrMalformed
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	if n == 0 || n > maxRecordPayload {
		return ErrMalformed
	}
	return nil
}

// ParseClientHello parses a complete byte slice holding one or more TLS
// handshake records that carry exactly one ClientHello and nothing else.
func ParseClientHello(data []byte) (*ClientHello, error) {
	if len(data) == 0 {
		return nil, ErrTruncated
	}
	if len(data) > MaxClientHelloBytes+maxHelloRecords*recordHeaderLen {
		return nil, ErrTooLarge
	}
	var hs []byte
	need := -1
	records := 0
	off := 0
	for need < 0 || len(hs) < need {
		if len(data)-off < recordHeaderLen {
			if len(data) > off && data[off] != recordTypeHandshake && records == 0 {
				return nil, ErrNotTLS
			}
			return nil, ErrTruncated
		}
		hdr := data[off : off+recordHeaderLen]
		if err := checkRecordHeader(hdr, records == 0); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint16(hdr[3:5]))
		if records >= maxHelloRecords {
			return nil, ErrTooLarge
		}
		off += recordHeaderLen
		if len(data)-off < n {
			return nil, ErrTruncated
		}
		hs = append(hs, data[off:off+n]...)
		off += n
		records++
		if need < 0 && len(hs) >= 4 {
			if hs[0] != handshakeTypeClientHello {
				return nil, ErrNotTLS
			}
			need = 4 + int(uint32(hs[1])<<16|uint32(hs[2])<<8|uint32(hs[3]))
			if need > MaxClientHelloBytes {
				return nil, ErrTooLarge
			}
		}
	}
	if len(hs) != need || off != len(data) {
		return nil, errTrailingWrap()
	}
	ch, err := parseHandshake(hs)
	if err != nil {
		return nil, err
	}
	ch.Raw = append([]byte(nil), data...)
	ch.RecordCount = records
	return ch, nil
}

// reader is a bounds-checked big-endian cursor.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) u8() int {
	if len(r.b) < 1 {
		r.bad = true
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return int(v)
}
func (r *reader) u16() int {
	if len(r.b) < 2 {
		r.bad = true
		return 0
	}
	v := binary.BigEndian.Uint16(r.b)
	r.b = r.b[2:]
	return int(v)
}
func (r *reader) bytes(n int) []byte {
	if n < 0 || len(r.b) < n {
		r.bad = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

// parseHandshake validates one complete ClientHello handshake message.
func parseHandshake(hs []byte) (*ClientHello, error) {
	if len(hs) < 4 || hs[0] != handshakeTypeClientHello {
		return nil, ErrNotTLS
	}
	body := hs[4:]
	r := &reader{b: body}
	ver := r.u16()
	if r.bad || ver < 0x0300 || ver > 0x0304 {
		return nil, ErrMalformed
	}
	r.bytes(32) // random
	sid := r.u8()
	if sid > 32 {
		return nil, ErrMalformed
	}
	r.bytes(sid)
	cs := r.u16()
	if cs < 2 || cs%2 != 0 {
		return nil, ErrMalformed
	}
	r.bytes(cs)
	cm := r.u8()
	if cm < 1 {
		return nil, ErrMalformed
	}
	r.bytes(cm)
	if r.bad {
		return nil, ErrMalformed
	}
	if len(r.b) == 0 {
		return nil, ErrMissingSNI // no extensions block at all
	}
	extLen := r.u16()
	exts := r.bytes(extLen)
	if r.bad || len(r.b) != 0 {
		return nil, ErrMalformed
	}
	ch := &ClientHello{LegacyVer: uint16(ver), handshakeLen: len(hs)}
	seen := map[int]bool{}
	er := &reader{b: exts}
	sniFound := false
	for len(er.b) > 0 {
		typ := er.u16()
		n := er.u16()
		data := er.bytes(n)
		if er.bad {
			return nil, ErrMalformed
		}
		if seen[typ] {
			return nil, ErrMalformed // RFC 8446 §4.2: no duplicate extensions
		}
		seen[typ] = true
		switch typ {
		case extServerName:
			name, err := parseServerName(data)
			if err != nil {
				return nil, err
			}
			ch.SNI = name
			sniFound = true
		case extEncryptedClientHello:
			ch.ECH = true
		}
	}
	if !sniFound {
		return nil, ErrMissingSNI
	}
	return ch, nil
}

func parseServerName(data []byte) (string, error) {
	r := &reader{b: data}
	listLen := r.u16()
	list := r.bytes(listLen)
	if r.bad || len(r.b) != 0 {
		return "", ErrMalformed // trailing garbage after server_name_list
	}
	if listLen == 0 {
		return "", ErrMissingSNI
	}
	lr := &reader{b: list}
	var name string
	count := 0
	for len(lr.b) > 0 {
		typ := lr.u8()
		n := lr.u16()
		v := lr.bytes(n)
		if lr.bad {
			return "", ErrMalformed
		}
		count++
		if count > 1 {
			return "", ErrMultipleSNI
		}
		if typ != serverNameTypeHostName {
			return "", ErrInvalidSNI
		}
		name = string(v)
	}
	return ValidateSNIHostname(name)
}

// ValidateSNIHostname enforces a strict LDH hostname (RFC 6066 §3 / RFC
// 1123): ASCII only, 1..253 bytes, labels 1..63 of [A-Za-z0-9-] without
// leading or trailing hyphens, no trailing dot, not an IP literal and not
// an all-numeric final label. It returns the lowercase form.
func ValidateSNIHostname(name string) (string, error) {
	if name == "" {
		return "", ErrMissingSNI
	}
	if strings.ContainsAny(name, ":[]") {
		if _, err := netip.ParseAddr(strings.Trim(name, "[]")); err == nil {
			return "", ErrIPLiteralSNI
		}
		return "", ErrInvalidSNI
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return "", ErrIPLiteralSNI
	}
	if len(name) > 253 {
		return "", ErrInvalidSNI
	}
	labels := strings.Split(name, ".")
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", ErrInvalidSNI
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return "", ErrInvalidSNI
			}
		}
	}
	last := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		// Dotted-numeric forms (e.g. inet_aton shorthand "1.2.3") are
		// treated as IP literals, never as hostnames.
		return "", ErrIPLiteralSNI
	}
	return strings.ToLower(name), nil
}
