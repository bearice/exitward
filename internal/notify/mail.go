package notify

import (
	"bytes"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Limits on text taken from network traffic (host names, domains, IDS
// signatures) before it goes into a mail.
const (
	maxSubjectRunes = 200
	maxBodyBytes    = 256 << 10
)

// cleanText makes s safe to show in a plain-text body line: invalid UTF-8
// is replaced, and every control character except tab becomes a space, so
// a value cannot start a new line, a header or a MIME part.
func cleanText(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	return strings.Map(func(r rune) rune {
		if r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
}

// cleanBody keeps line breaks but removes every other control character
// (including bare CR) and caps the size.
func cleanBody(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
	if len(s) > maxBodyBytes {
		cut := maxBodyBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "\n[truncated]\n"
	}
	return s
}

// truncRunes shortens s to at most n runes, ending in "..." when cut.
func truncRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:max(n-3, 0)]) + "..."
}

// encodeSubject returns a header-safe Subject value: control characters are
// removed, the length capped, and anything beyond printable ASCII encoded
// as RFC 2047 words.
func encodeSubject(s string) string {
	s = strings.TrimSpace(truncRunes(strings.Join(strings.Fields(cleanText(s)), " "), maxSubjectRunes))
	return mime.QEncoding.Encode("UTF-8", s)
}

// messageIDDomain returns the domain for Message-ID from the From address.
func messageIDDomain(from string) string {
	if a, err := mail.ParseAddress(from); err == nil {
		from = a.Address
	}
	if i := strings.LastIndexByte(from, '@'); i >= 0 {
		d := strings.Trim(from[i+1:], "<> ")
		if d != "" && !strings.ContainsAny(d, " \t\r\n<>()[]\\,;:\"") {
			return d
		}
	}
	return "exitward.invalid"
}

// buildMessage renders an RFC 5322 message with Date, Message-ID, an
// encoded Subject and a quoted-printable UTF-8 text body. idPart must be
// unique per logical mail (retries reuse it, so a receiver can recognise a
// repeat delivery).
func buildMessage(from string, to []string, subject, body, idPart string, now time.Time) ([]byte, error) {
	var b bytes.Buffer
	hdr := func(k, v string) { fmt.Fprintf(&b, "%s: %s\r\n", k, v) }
	hdr("From", sanitizeHeader(from))
	hdr("To", sanitizeHeader(strings.Join(to, ", ")))
	hdr("Subject", encodeSubject(subject))
	hdr("Date", now.Format(time.RFC1123Z))
	hdr("Message-ID", fmt.Sprintf("<%s@%s>", sanitizeMessageIDPart(idPart), messageIDDomain(from)))
	hdr("MIME-Version", "1.0")
	hdr("Content-Type", "text/plain; charset=UTF-8")
	hdr("Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\r\n")
	qp := quotedprintable.NewWriter(&b)
	if _, err := qp.Write([]byte(cleanBody(body))); err != nil {
		return nil, err
	}
	if err := qp.Close(); err != nil {
		return nil, err
	}
	b.WriteString("\r\n")
	return b.Bytes(), nil
}

func sanitizeMessageIDPart(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 128 && (r == '.' || r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)) {
			return r
		}
		return '-'
	}, s)
}
