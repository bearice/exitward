package proxy

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

type testExt struct {
	typ  uint16
	data []byte
}

func sniExtRaw(entries ...[]byte) testExt {
	var list []byte
	for _, e := range entries {
		list = append(list, e...)
	}
	d := binary.BigEndian.AppendUint16(nil, uint16(len(list)))
	return testExt{extServerName, append(d, list...)}
}

func sniEntry(name string) []byte {
	e := []byte{serverNameTypeHostName}
	e = binary.BigEndian.AppendUint16(e, uint16(len(name)))
	return append(e, name...)
}

func sniExt(names ...string) testExt {
	var es [][]byte
	for _, n := range names {
		es = append(es, sniEntry(n))
	}
	return sniExtRaw(es...)
}

// buildHelloMsg returns a ClientHello handshake message with the given
// extensions (nil = no extensions block).
func buildHelloMsg(exts []testExt) []byte {
	body := []byte{0x03, 0x03}
	body = append(body, bytes.Repeat([]byte{0xAB}, 32)...)
	body = append(body, 0)                // session id
	body = append(body, 0, 2, 0x13, 0x01) // one cipher suite
	body = append(body, 1, 0)             // null compression
	if exts != nil {
		var eb []byte
		for _, e := range exts {
			eb = binary.BigEndian.AppendUint16(eb, e.typ)
			eb = binary.BigEndian.AppendUint16(eb, uint16(len(e.data)))
			eb = append(eb, e.data...)
		}
		body = binary.BigEndian.AppendUint16(body, uint16(len(eb)))
		body = append(body, eb...)
	}
	msg := []byte{handshakeTypeClientHello, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(msg, body...)
}

// recordize splits a handshake message into TLS records of at most frag bytes.
func recordize(msg []byte, frag int) []byte {
	var out []byte
	for len(msg) > 0 {
		n := min(frag, len(msg))
		out = append(out, recordTypeHandshake, 0x03, 0x01, byte(n>>8), byte(n))
		out = append(out, msg[:n]...)
		msg = msg[n:]
	}
	return out
}

func helloRecords(exts ...testExt) []byte { return recordize(buildHelloMsg(exts), 1<<14) }

// realClientHello captures the bytes Go's crypto/tls client sends.
func realClientHello(t testing.TB, serverName string, extra func(*tls.Config)) []byte {
	t.Helper()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	cfg := &tls.Config{ServerName: serverName, InsecureSkipVerify: true}
	if extra != nil {
		extra(cfg)
	}
	go func() { _ = tls.Client(c1, cfg).Handshake() }()
	_ = c2.SetReadDeadline(time.Now().Add(5 * time.Second))
	var buf bytes.Buffer
	hdr := make([]byte, 5)
	if _, err := ioReadFull(c2, hdr); err != nil {
		t.Fatal(err)
	}
	n := int(binary.BigEndian.Uint16(hdr[3:]))
	body := make([]byte, n)
	if _, err := ioReadFull(c2, body); err != nil {
		t.Fatal(err)
	}
	buf.Write(hdr)
	buf.Write(body)
	return buf.Bytes()
}

func ioReadFull(c net.Conn, b []byte) (int, error) {
	got := 0
	for got < len(b) {
		n, err := c.Read(b[got:])
		got += n
		if err != nil {
			return got, err
		}
	}
	return got, nil
}

func TestParseRealClientHello(t *testing.T) {
	raw := realClientHello(t, "API.Example.com", nil)
	ch, err := ParseClientHello(raw)
	if err != nil {
		t.Fatal(err)
	}
	if ch.SNI != "api.example.com" || ch.ECH || !bytes.Equal(ch.Raw, raw) {
		t.Fatalf("unexpected %+v", ch)
	}
}

func TestFragmentedClientHello(t *testing.T) {
	msg := buildHelloMsg([]testExt{sniExt("frag.example.net"), {0x000a, []byte{0, 2, 0, 0x1d}}})
	for _, frag := range []int{1, 7, 64} {
		raw := recordize(msg, frag)
		if frag == 1 {
			// 1-byte fragments exceed the record-count bound: rejected, not buffered.
			if _, err := ParseClientHello(raw); !errors.Is(err, ErrTooLarge) {
				t.Fatalf("frag=1: want ErrTooLarge, got %v", err)
			}
			continue
		}
		ch, err := ParseClientHello(raw)
		if err != nil {
			t.Fatalf("frag=%d: %v", frag, err)
		}
		if ch.SNI != "frag.example.net" || ch.RecordCount < 2 || !bytes.Equal(ch.Raw, raw) {
			t.Fatalf("frag=%d: %+v", frag, ch)
		}
		// Same over a socket: exactly the hello records are consumed, and
		// the bytes after them stay unread.
		c1, c2 := net.Pipe()
		go func() { c1.Write(append(append([]byte(nil), raw...), []byte("NEXT")...)); c1.Close() }()
		got, err := ReadClientHello(c2, time.Second)
		if err != nil || !bytes.Equal(got.Raw, raw) || got.SNI != "frag.example.net" {
			t.Fatalf("frag=%d: read %v %+v", frag, err, got)
		}
		rest := make([]byte, 4)
		if _, err := ioReadFull(c2, rest); err != nil || string(rest) != "NEXT" {
			t.Fatalf("frag=%d: over-read: %q %v", frag, rest, err)
		}
		c2.Close()
	}
}

func TestClientHelloRejections(t *testing.T) {
	long := strings.Repeat("a", 63)
	tooLong := strings.Join([]string{long, long, long, long, "com"}, ".")
	trailing := sniExt("ok.example.com")
	trailing.data = append(trailing.data, 0xFF)
	trailingInList := sniExtRaw(append(sniEntry("ok.example.com"), 0x00))
	cases := []struct {
		name string
		raw  []byte
		want error
	}{
		{"http request", []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"), ErrNotTLS},
		{"empty", nil, ErrTruncated},
		{"truncated record", helloRecords(sniExt("a.example.com"))[:20], ErrTruncated},
		{"missing sni", helloRecords(testExt{0x000a, []byte{0, 2, 0, 0x1d}}), ErrMissingSNI},
		{"no extensions", recordize(buildHelloMsg(nil), 1<<14), ErrMissingSNI},
		{"multiple sni", helloRecords(sniExt("a.example.com", "b.example.com")), ErrMultipleSNI},
		{"ipv4 literal", helloRecords(sniExt("192.0.2.10")), ErrIPLiteralSNI},
		{"ipv6 literal", helloRecords(sniExt("2001:db8::1")), ErrIPLiteralSNI},
		{"bracketed ipv6", helloRecords(sniExt("[2001:db8::1]")), ErrIPLiteralSNI},
		{"numeric shorthand", helloRecords(sniExt("10.1")), ErrIPLiteralSNI},
		{"underscore", helloRecords(sniExt("bad_name.example.com")), ErrInvalidSNI},
		{"trailing dot", helloRecords(sniExt("example.com.")), ErrInvalidSNI},
		{"leading hyphen", helloRecords(sniExt("-x.example.com")), ErrInvalidSNI},
		{"label too long", helloRecords(sniExt(long + "a.example.com")), ErrInvalidSNI},
		{"name too long", helloRecords(sniExt(tooLong)), ErrInvalidSNI},
		{"non-ascii", helloRecords(sniExt("bücher.example")), ErrInvalidSNI},
		{"trailing garbage in sni ext", helloRecords(trailing), ErrMalformed},
		{"trailing garbage in sni list", helloRecords(trailingInList), ErrMalformed},
		{"duplicate extension", helloRecords(sniExt("a.example.com"), testExt{0x000a, nil}, testExt{0x000a, nil}), ErrMalformed},
		{"trailing record bytes", append(helloRecords(sniExt("a.example.com")), 0x16), ErrMalformed},
		{"wrong handshake type", recordize(append([]byte{0x02}, buildHelloMsg([]testExt{sniExt("a.example.com")})[1:]...), 1<<14), ErrNotTLS},
		{"alert record", []byte{0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x28}, ErrNotTLS},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ch, err := ParseClientHello(tc.raw)
			if !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v (%+v)", tc.want, err, ch)
			}
			if HelloReason(err) == "" {
				t.Fatal("every rejection needs a deny reason")
			}
		})
	}
}

func TestClientHelloTooLarge(t *testing.T) {
	big := testExt{0x0015, make([]byte, MaxClientHelloBytes)} // padding extension
	raw := recordize(buildHelloMsg([]testExt{sniExt("a.example.com"), big}), 1<<14)
	if _, err := ParseClientHello(raw); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
	c1, c2 := net.Pipe()
	defer c2.Close()
	go func() { c1.Write(raw); c1.Close() }()
	if _, err := ReadClientHello(c2, time.Second); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("socket: want ErrTooLarge, got %v", err)
	}
}

func TestReadClientHelloTimeout(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go c1.Write(helloRecords(sniExt("slow.example.com"))[:10])
	start := time.Now()
	_, err := ReadClientHello(c2, 100*time.Millisecond)
	if !errors.Is(err, ErrHelloTimeout) || time.Since(start) > 2*time.Second {
		t.Fatalf("want timeout, got %v", err)
	}
}

func TestECHDetection(t *testing.T) {
	raw := helloRecords(sniExt("outer.example.com"), testExt{extEncryptedClientHello, []byte{0x00, 0x01, 0x02}})
	ch, err := ParseClientHello(raw)
	if err != nil || !ch.ECH || ch.SNI != "outer.example.com" {
		t.Fatalf("ech %v %+v", err, ch)
	}
}

func FuzzParseClientHello(f *testing.F) {
	f.Add(realClientHello(f, "seed.example.com", nil))
	f.Add(helloRecords(sniExt("a.example.com")))
	f.Add(recordize(buildHelloMsg([]testExt{sniExt("frag.example.com")}), 9))
	f.Add(helloRecords(sniExt("a.example.com", "b.example.com")))
	f.Add(helloRecords(sniExt("192.0.2.1"), testExt{extEncryptedClientHello, []byte{1}}))
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		ch, err := ParseClientHello(data)
		if err != nil {
			if ch != nil {
				t.Fatal("non-nil hello with error")
			}
			if HelloReason(err) == "" {
				t.Fatal("missing deny reason")
			}
			return
		}
		if !bytes.Equal(ch.Raw, data) {
			t.Fatal("raw bytes not preserved")
		}
		if v, err := ValidateSNIHostname(ch.SNI); err != nil || v != ch.SNI {
			t.Fatalf("accepted invalid SNI %q", ch.SNI)
		}
		// The socket reader must agree with the slice parser.
		c1, c2 := net.Pipe()
		go func() { c1.Write(data); c1.Close() }()
		got, err := ReadClientHello(c2, time.Second)
		c2.Close()
		if err != nil || got.SNI != ch.SNI || !bytes.Equal(got.Raw, data) {
			t.Fatalf("reader disagrees: %v", err)
		}
	})
}
