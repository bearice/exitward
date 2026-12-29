package hostctx

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestParseNormalizes(t *testing.T) {
	c, err := Parse([]byte(`{"summary":"  Web node \r\n second line ","tags":["Prod","prod"," web server ","a_b"],
		"services":[{"name":"nginx","ports":[443,80,443]}],
		"expected_egress":[{"target":"*.Example.ORG","ports":[443]},{"target":"192.0.2.9"},{"target":"2001:db8::/32","proto":"UDP"},{"target":"api.example.net","target_type":"domain","proto":"tcp"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Summary != "Web node \n second line" || strings.Join(c.Tags, ",") != "a-b,prod,web-server" {
		t.Fatalf("text/tags: %+v", c)
	}
	if got := c.Services[0].Ports; len(got) != 2 || got[0] != 80 || got[1] != 443 {
		t.Fatalf("ports: %v", got)
	}
	e := c.ExpectedEgress
	if e[0].Target != "example.org" || e[0].TargetType != TargetDomainSuffix || e[0].Proto != "any" ||
		e[1].TargetType != TargetIP || e[2].TargetType != TargetCIDR || e[2].Proto != "udp" || e[3].TargetType != TargetDomain {
		t.Fatalf("egress: %+v", e)
	}
	// Canonical form is stable (normalizing twice is a no-op).
	again, err := Parse([]byte(Canonical(c)))
	if err != nil || Canonical(again) != Canonical(c) {
		t.Fatalf("canonical not stable: %v", err)
	}
	if empty, _ := Parse([]byte(`{}`)); Canonical(empty) != "{}" || !empty.IsEmpty() {
		t.Fatal("empty context must canonicalize to {}")
	}
}

func TestParseRejects(t *testing.T) {
	big := strings.Repeat("x", 250)
	var egress []string
	for i := 0; i < MaxExpectedEgress; i++ {
		egress = append(egress, `{"target":"h`+strings.Repeat("y", 40)+string(rune('a'+i%26))+`.example.com","purpose":"`+big+`"}`)
	}
	cases := map[string]string{
		"unknown field":   `{"summary":"x","extra":1}`,
		"trailing":        `{"summary":"x"} {}`,
		"control":         `{"summary":"a\u0000b"}`,
		"bidi":            `{"owner":"a\u202eb"}`,
		"newline in os":   `{"os":"a\nb"}`,
		"tag":             `{"tags":["no!"]}`,
		"service no name": `{"services":[{"ports":[1]}]}`,
		"port range":      `{"services":[{"name":"x","ports":[0]}]}`,
		"bad ip":          `{"expected_egress":[{"target":"999.1.1.1","target_type":"ip"}]}`,
		"bad type":        `{"expected_egress":[{"target":"x.example","target_type":"url"}]}`,
		"bad proto":       `{"expected_egress":[{"target":"x.example.com","proto":"sctp"}]}`,
		"icmp ports":      `{"expected_egress":[{"target":"x.example.com","proto":"icmp","ports":[1]}]}`,
		"summary len":     `{"summary":"` + strings.Repeat("s", MaxSummaryRunes+1) + `"}`,
		"oversize":        `{"expected_egress":[` + strings.Join(egress, ",") + `]}`,
		"not object":      `[1]`,
	}
	for name, raw := range cases {
		if _, err := Parse([]byte(raw)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want ErrInvalid, got %v", name, err)
		}
	}
}

func TestForPromptBounded(t *testing.T) {
	c := &Context{Summary: strings.Repeat("s", 500), TriageGuidance: strings.Repeat("g", 2000)}
	for i := 0; i < 40; i++ {
		c.Tags = append(c.Tags, "tag-"+strings.Repeat("t", 40))
		c.ExpectedEgress = append(c.ExpectedEgress, ExpectedEgress{Target: "svc.example.com", TargetType: TargetDomain, Proto: "tcp", Purpose: strings.Repeat("p", 200)})
		c.Services = append(c.Services, Service{Name: "svc", Description: strings.Repeat("d", 200)})
	}
	for _, limit := range []int{256, 1024, PromptDefaultMaxBytes} {
		out := ForPrompt(c, limit)
		b, _ := json.Marshal(out)
		if len(b) > limit {
			t.Fatalf("limit %d: got %d bytes", limit, len(b))
		}
	}
	if ForPrompt(&Context{}, 100) != nil || ForPrompt(nil, 100) != nil {
		t.Fatal("empty context must be omitted from prompts")
	}
}
