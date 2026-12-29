package protocol

import (
	"strings"
	"testing"
)

func TestSanitizeHostname(t *testing.T) {
	ok := map[string]string{"laptop-01": "laptop-01", " printer.example.org. ": "printer.example.org", "TV_Living": "TV_Living"}
	for in, want := range ok {
		if got, valid := SanitizeHostname(in); !valid || got != want {
			t.Fatalf("SanitizeHostname(%q) = %q,%v want %q", in, got, valid, want)
		}
	}
	for _, in := range []string{"", "*", "two words", "tab\there", "ctl\x01", "-lead", ".lead", "ünï", strings.Repeat("a", MaxHostnameLen+1)} {
		if got, valid := SanitizeHostname(in); valid {
			t.Fatalf("SanitizeHostname(%q) accepted as %q", in, got)
		}
	}
}
