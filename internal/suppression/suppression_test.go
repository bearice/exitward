package suppression

import (
	"errors"
	"strings"
	"testing"

	"github.com/bearice/exitward/internal/store"
)

func TestNormalizeSignaturePrefix(t *testing.T) {
	base := func(v string) Spec {
		return Spec{Source: "suricata", MatchKind: " Signature_Prefix ", MatchValue: v, ScopeType: "host", ScopeID: "ws-1",
			TargetType: "ip", TargetValue: "203.0.113.9", DstPort: 443}
	}
	for _, bad := range []string{"", "   ", "ET", "ET ", " ETT ", "ab\t", strings.Repeat("x", 513)} {
		sp := base(bad)
		if err := Normalize(&sp, "net-a"); !errors.Is(err, ErrInvalid) {
			t.Errorf("prefix %q accepted", bad)
		}
	}
	sp := base("  ET TOR Known Tor Relay ")
	if err := Normalize(&sp, "net-a"); err != nil || sp.MatchKind != MatchSignaturePrefix || sp.MatchValue != "ET TOR Known Tor Relay" {
		t.Fatalf("normalize: %v %+v", err, sp)
	}
	sp = base("ETPO")
	if err := Normalize(&sp, "net-a"); err != nil {
		t.Fatalf("4-char prefix rejected: %v", err)
	}
}

func TestSignaturePrefixMatch(t *testing.T) {
	const prefix = "ET TOR Known Tor Relay"
	for sig, want := range map[string]bool{
		"SID:2522000 ET TOR Known Tor Relay/Router (Not Exit) Node Traffic group 1":  true,
		"SID:2522146 ET TOR Known Tor Relay/Router (Not Exit) Node Traffic group 74": true,
		"sid:2522146   et tor known TOR relay/router group 74":                       true,
		"ET TOR Known Tor Relay/Router group 3":                                      true,
		"  ET TOR Known Tor Relay":                                                   true,
		"SID:2522999 ET TOR Known Tor Exit Node Traffic group 9":                     false,
		"SID:2013028 ET POLICY curl User-Agent Outbound":                             false,
		"SID: ET TOR Known Tor Relay":                                                false, // malformed tag is not stripped
		"XSID:1 ET TOR Known Tor Relay":                                              false,
		"ET TOR Known Tor Rela":                                                      false,
		"":                                                                           false,
	} {
		if got := SignaturePrefixMatch(sig, prefix); got != want {
			t.Errorf("SignaturePrefixMatch(%q) = %v, want %v", sig, got, want)
		}
	}
	for _, p := range []string{"", "ET ", "  ET  "} {
		if SignaturePrefixMatch("ET TOR Known Tor Relay", p) {
			t.Errorf("short prefix %q matched", p)
		}
	}
	// A prefix including the SID tag matches only that exact SID.
	if !SignaturePrefixMatch("SID:2522000 ET TOR x", "SID:2522000 ET") || SignaturePrefixMatch("SID:2522001 ET TOR x", "SID:2522000 ET") {
		t.Error("SID-tagged prefix")
	}
}

func TestMatchesSignaturePrefixScopes(t *testing.T) {
	host := &store.HostRecord{ID: "ws-1", NetworkID: "net-a", Role: "workstation"}
	sup := store.SignalSuppressionRecord{ID: "p1", NetworkID: "net-a", Source: "suricata", MatchKind: MatchSignaturePrefix,
		MatchValue: "ET TOR Known Tor Relay", ScopeType: ScopeHost, ScopeID: "ws-1", TargetType: TargetIP, TargetValue: "203.0.113.9",
		L4Proto: "tcp", DstPort: 443}
	c := Candidate{Source: "suricata", SID: 2522000, HasSID: true, Scenario: "SID:2522000 ET TOR Known Tor Relay/Router group 1",
		NetworkID: "net-a", Host: host, IPs: []string{"203.0.113.9"}, L4Proto: "tcp", DstPort: 443}
	if !Matches(sup, c) {
		t.Fatal("rotating SID within family must match")
	}
	c.SID, c.Scenario = 2522146, "SID:2522146 ET TOR Known Tor Relay/Router group 74"
	if !Matches(sup, c) {
		t.Fatal("second rotating SID must match")
	}
	for name, mut := range map[string]func(*Candidate){
		"other signature": func(c *Candidate) { c.Scenario = "SID:1 ET POLICY other" },
		"other host":      func(c *Candidate) { c.Host = &store.HostRecord{ID: "ws-2"} },
		"other port":      func(c *Candidate) { c.DstPort = 54321 },
		"other ip":        func(c *Candidate) { c.IPs = []string{"203.0.113.10"} },
		"other source":    func(c *Candidate) { c.Source = "crowdsec" },
	} {
		cc := c
		mut(&cc)
		if Matches(sup, cc) {
			t.Errorf("%s matched", name)
		}
	}
	// A stored prefix shorter than the minimum (e.g. inserted out of band)
	// never matches.
	sup.MatchValue = "ET"
	if Matches(sup, c) {
		t.Error("short stored prefix matched")
	}
}
