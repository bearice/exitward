package dnstap

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Minimal hand-written protobuf (proto2 wire format) decoder for the subset
// of dnstap.proto Exitward needs. Unknown fields are skipped; groups and
// malformed varints/lengths are rejected.

// dnstap.Dnstap.Type
const dnstapTypeMessage = 1

// dnstap.Message.Type values used by Exitward.
const (
	MessageAuthQuery         = 1
	MessageAuthResponse      = 2
	MessageResolverQuery     = 3
	MessageResolverResponse  = 4
	MessageClientQuery       = 5
	MessageClientResponse    = 6
	MessageForwarderQuery    = 7
	MessageForwarderResponse = 8
)

// dnstap.SocketFamily
const (
	SocketFamilyINET  = 1
	SocketFamilyINET6 = 2
)

const (
	wireVarint  = 0
	wireFixed64 = 1
	wireBytes   = 2
	wireFixed32 = 5
)

var errProto = errors.New("dnstap: malformed protobuf")

// Message is the decoded subset of dnstap.Message.
type Message struct {
	Type             int
	SocketFamily     int
	SocketProtocol   int
	QueryAddress     []byte
	ResponseAddress  []byte
	QueryPort        uint32
	ResponsePort     uint32
	QueryTimeSec     uint64
	QueryTimeNsec    uint32
	ResponseTimeSec  uint64
	ResponseTimeNsec uint32
	QueryMessage     []byte
	ResponseMessage  []byte
}

// Frame is the decoded subset of dnstap.Dnstap.
type Frame struct {
	Identity []byte
	Version  []byte
	Type     int
	Message  *Message
}

type pbField struct {
	num    uint64
	wire   int
	varint uint64
	bytes  []byte
}

// pbIter walks the fields of one serialized protobuf message.
type pbIter struct {
	b []byte
}

func (it *pbIter) next() (pbField, bool, error) {
	if len(it.b) == 0 {
		return pbField{}, false, nil
	}
	key, n := binary.Uvarint(it.b)
	if n <= 0 {
		return pbField{}, false, fmt.Errorf("%w: bad field key", errProto)
	}
	it.b = it.b[n:]
	f := pbField{num: key >> 3, wire: int(key & 7)}
	if f.num == 0 {
		return pbField{}, false, fmt.Errorf("%w: field number 0", errProto)
	}
	switch f.wire {
	case wireVarint:
		v, n := binary.Uvarint(it.b)
		if n <= 0 {
			return pbField{}, false, fmt.Errorf("%w: bad varint", errProto)
		}
		f.varint, it.b = v, it.b[n:]
	case wireFixed64:
		if len(it.b) < 8 {
			return pbField{}, false, fmt.Errorf("%w: short fixed64", errProto)
		}
		f.varint, it.b = binary.LittleEndian.Uint64(it.b), it.b[8:]
	case wireFixed32:
		if len(it.b) < 4 {
			return pbField{}, false, fmt.Errorf("%w: short fixed32", errProto)
		}
		f.varint, it.b = uint64(binary.LittleEndian.Uint32(it.b)), it.b[4:]
	case wireBytes:
		l, n := binary.Uvarint(it.b)
		if n <= 0 || l > uint64(len(it.b)-n) {
			return pbField{}, false, fmt.Errorf("%w: bad length", errProto)
		}
		f.bytes, it.b = it.b[n:n+int(l)], it.b[n+int(l):]
	default:
		return pbField{}, false, fmt.Errorf("%w: unsupported wire type %d", errProto, f.wire)
	}
	return f, true, nil
}

// DecodeFrame parses a serialized dnstap.Dnstap message. Returned byte
// slices alias b.
func DecodeFrame(b []byte) (*Frame, error) {
	fr := &Frame{}
	it := pbIter{b: b}
	for {
		f, ok, err := it.next()
		if err != nil {
			return nil, err
		}
		if !ok {
			break
		}
		switch {
		case f.num == 1 && f.wire == wireBytes:
			fr.Identity = f.bytes
		case f.num == 2 && f.wire == wireBytes:
			fr.Version = f.bytes
		case f.num == 15 && f.wire == wireVarint:
			fr.Type = int(f.varint)
		case f.num == 14 && f.wire == wireBytes:
			m, err := decodeMessage(f.bytes)
			if err != nil {
				return nil, err
			}
			fr.Message = m
		}
	}
	return fr, nil
}

func decodeMessage(b []byte) (*Message, error) {
	m := &Message{}
	it := pbIter{b: b}
	for {
		f, ok, err := it.next()
		if err != nil {
			return nil, err
		}
		if !ok {
			return m, nil
		}
		switch f.wire {
		case wireVarint:
			switch f.num {
			case 1:
				m.Type = int(f.varint)
			case 2:
				m.SocketFamily = int(f.varint)
			case 3:
				m.SocketProtocol = int(f.varint)
			case 6:
				m.QueryPort = uint32(f.varint)
			case 7:
				m.ResponsePort = uint32(f.varint)
			case 8:
				m.QueryTimeSec = f.varint
			case 12:
				m.ResponseTimeSec = f.varint
			}
		case wireFixed32:
			switch f.num {
			case 9:
				m.QueryTimeNsec = uint32(f.varint)
			case 13:
				m.ResponseTimeNsec = uint32(f.varint)
			}
		case wireBytes:
			switch f.num {
			case 4:
				m.QueryAddress = f.bytes
			case 5:
				m.ResponseAddress = f.bytes
			case 10:
				m.QueryMessage = f.bytes
			case 14:
				m.ResponseMessage = f.bytes
			}
		}
	}
}

// ---------------------------------------------------------------- encoder

// The encoder below is the inverse of the decoder above. It is used by tests
// and tooling to synthesize dnstap frames without external dependencies.

func appendKey(b []byte, num, wire int) []byte {
	return binary.AppendUvarint(b, uint64(num)<<3|uint64(wire))
}

func appendVarintField(b []byte, num int, v uint64) []byte {
	return binary.AppendUvarint(appendKey(b, num, wireVarint), v)
}

func appendBytesField(b []byte, num int, v []byte) []byte {
	b = binary.AppendUvarint(appendKey(b, num, wireBytes), uint64(len(v)))
	return append(b, v...)
}

func appendFixed32Field(b []byte, num int, v uint32) []byte {
	return binary.LittleEndian.AppendUint32(appendKey(b, num, wireFixed32), v)
}

// EncodeFrame serializes fr as a dnstap.Dnstap protobuf message.
func EncodeFrame(fr *Frame) []byte {
	var b []byte
	if len(fr.Identity) > 0 {
		b = appendBytesField(b, 1, fr.Identity)
	}
	if len(fr.Version) > 0 {
		b = appendBytesField(b, 2, fr.Version)
	}
	if m := fr.Message; m != nil {
		var mb []byte
		mb = appendVarintField(mb, 1, uint64(m.Type))
		if m.SocketFamily != 0 {
			mb = appendVarintField(mb, 2, uint64(m.SocketFamily))
		}
		if m.SocketProtocol != 0 {
			mb = appendVarintField(mb, 3, uint64(m.SocketProtocol))
		}
		if m.QueryAddress != nil {
			mb = appendBytesField(mb, 4, m.QueryAddress)
		}
		if m.ResponseAddress != nil {
			mb = appendBytesField(mb, 5, m.ResponseAddress)
		}
		if m.QueryPort != 0 {
			mb = appendVarintField(mb, 6, uint64(m.QueryPort))
		}
		if m.ResponsePort != 0 {
			mb = appendVarintField(mb, 7, uint64(m.ResponsePort))
		}
		if m.QueryTimeSec != 0 {
			mb = appendVarintField(mb, 8, m.QueryTimeSec)
			mb = appendFixed32Field(mb, 9, m.QueryTimeNsec)
		}
		if m.QueryMessage != nil {
			mb = appendBytesField(mb, 10, m.QueryMessage)
		}
		if m.ResponseTimeSec != 0 {
			mb = appendVarintField(mb, 12, m.ResponseTimeSec)
			mb = appendFixed32Field(mb, 13, m.ResponseTimeNsec)
		}
		if m.ResponseMessage != nil {
			mb = appendBytesField(mb, 14, m.ResponseMessage)
		}
		b = appendBytesField(b, 14, mb)
	}
	typ := fr.Type
	if typ == 0 {
		typ = dnstapTypeMessage
	}
	return appendVarintField(b, 15, uint64(typ))
}
