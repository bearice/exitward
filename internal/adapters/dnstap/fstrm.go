package dnstap

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Frame Streams (fstrm) control frame types.
const (
	ControlAccept uint32 = 0x01
	ControlStart  uint32 = 0x02
	ControlStop   uint32 = 0x03
	ControlReady  uint32 = 0x04
	ControlFinish uint32 = 0x05

	// controlFieldContentType is the only defined control field.
	controlFieldContentType uint32 = 0x01
)

// ContentType is the Frame Streams content type of dnstap payloads.
const ContentType = "protobuf:dnstap.Dnstap"

// MaxControlFrameBytes caps a control frame (fstrm uses 512).
const MaxControlFrameBytes = 512

// DefaultMaxFrameBytes caps one data frame (one serialized Dnstap message).
const DefaultMaxFrameBytes = 64 << 10

var (
	// ErrFrameTooLarge reports a data or control frame above the cap.
	ErrFrameTooLarge = errors.New("dnstap: frame exceeds size limit")
	// ErrProtocol reports a Frame Streams handshake/state violation.
	ErrProtocol = errors.New("dnstap: frame streams protocol violation")
)

// ControlFrame is a decoded Frame Streams control frame.
type ControlFrame struct {
	Type         uint32
	ContentTypes []string
}

// frameReader reads Frame Streams frames with strict size caps.
type frameReader struct {
	r        *bufio.Reader
	maxFrame uint32
	buf      []byte
	// frameStart / frameEnd, when set, arm and clear a completion deadline
	// once the first byte of a frame has arrived, so an idle stream may wait
	// indefinitely but a partially sent frame cannot pin the connection.
	frameStart func()
	frameEnd   func()
}

func newFrameReader(r io.Reader, maxFrame int) *frameReader {
	if maxFrame <= 0 {
		maxFrame = DefaultMaxFrameBytes
	}
	return &frameReader{r: bufio.NewReaderSize(r, 16<<10), maxFrame: uint32(maxFrame)}
}

// next returns either a data frame (ctrl == nil, data valid until the next
// call) or a control frame.
func (fr *frameReader) next() (data []byte, ctrl *ControlFrame, err error) {
	if fr.frameStart != nil {
		if _, err := fr.r.Peek(1); err != nil {
			return nil, nil, err
		}
		fr.frameStart()
		if fr.frameEnd != nil {
			defer fr.frameEnd()
		}
	}
	var hdr [4]byte
	if _, err := io.ReadFull(fr.r, hdr[:]); err != nil {
		return nil, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n != 0 {
		if n > fr.maxFrame {
			return nil, nil, fmt.Errorf("%w: data frame %d > %d bytes", ErrFrameTooLarge, n, fr.maxFrame)
		}
		if cap(fr.buf) < int(n) {
			fr.buf = make([]byte, n)
		}
		fr.buf = fr.buf[:n]
		if _, err := io.ReadFull(fr.r, fr.buf); err != nil {
			return nil, nil, noEOF(err)
		}
		return fr.buf, nil, nil
	}
	// Escape sequence: a control frame follows.
	if _, err := io.ReadFull(fr.r, hdr[:]); err != nil {
		return nil, nil, noEOF(err)
	}
	cl := binary.BigEndian.Uint32(hdr[:])
	if cl > MaxControlFrameBytes {
		return nil, nil, fmt.Errorf("%w: control frame %d > %d bytes", ErrFrameTooLarge, cl, MaxControlFrameBytes)
	}
	payload := make([]byte, cl)
	if _, err := io.ReadFull(fr.r, payload); err != nil {
		return nil, nil, noEOF(err)
	}
	cf, err := DecodeControl(payload)
	if err != nil {
		return nil, nil, err
	}
	return nil, cf, nil
}

func noEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// DecodeControl parses a control frame payload (without the escape and
// length prefix).
func DecodeControl(b []byte) (*ControlFrame, error) {
	if len(b) < 4 {
		return nil, fmt.Errorf("%w: short control frame", ErrProtocol)
	}
	cf := &ControlFrame{Type: binary.BigEndian.Uint32(b)}
	b = b[4:]
	for len(b) > 0 {
		if len(b) < 8 {
			return nil, fmt.Errorf("%w: truncated control field", ErrProtocol)
		}
		ft := binary.BigEndian.Uint32(b)
		fl := binary.BigEndian.Uint32(b[4:])
		b = b[8:]
		if uint64(fl) > uint64(len(b)) {
			return nil, fmt.Errorf("%w: control field overruns frame", ErrProtocol)
		}
		if ft == controlFieldContentType {
			cf.ContentTypes = append(cf.ContentTypes, string(b[:fl]))
		}
		b = b[fl:]
	}
	return cf, nil
}

// EncodeControl serializes a control frame including the 0 escape and length.
func EncodeControl(typ uint32, contentTypes ...string) []byte {
	payloadLen := 4
	for _, ct := range contentTypes {
		payloadLen += 8 + len(ct)
	}
	out := make([]byte, 8, 8+payloadLen)
	binary.BigEndian.PutUint32(out[4:], uint32(payloadLen))
	out = binary.BigEndian.AppendUint32(out, typ)
	for _, ct := range contentTypes {
		out = binary.BigEndian.AppendUint32(out, controlFieldContentType)
		out = binary.BigEndian.AppendUint32(out, uint32(len(ct)))
		out = append(out, ct...)
	}
	return out
}

// EncodeDataFrame prefixes payload with its big-endian length.
func EncodeDataFrame(payload []byte) []byte {
	out := make([]byte, 4, 4+len(payload))
	binary.BigEndian.PutUint32(out, uint32(len(payload)))
	return append(out, payload...)
}

func hasContentType(list []string, want string) bool {
	for _, ct := range list {
		if ct == want {
			return true
		}
	}
	return false
}
