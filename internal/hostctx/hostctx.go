// Package hostctx models persistent, structured, operator-curated host
// context (migration 0008). Host context is strictly ADVISORY documentation
// for humans and triage agents: what a host runs, which outbound endpoints
// are expected, and host-specific triage hints. It never creates, modifies or
// bypasses egress policy (policy_rules, network state_version, signed policy
// revisions); in particular expected_egress entries are documentation only.
package hostctx

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/bearice/exitward/internal/domain"
)

// Bounds. MaxSerializedBytes caps the canonical JSON stored in
// hosts.context_json.
const (
	MaxSerializedBytes    = 16 * 1024
	MaxSummaryRunes       = 500
	MaxOSRunes            = 128
	MaxOwnerRunes         = 128
	MaxGuidanceRunes      = 2000
	MaxTags               = 32
	MaxTagLen             = 48
	MaxServices           = 32
	MaxServiceNameRunes   = 64
	MaxDescriptionRunes   = 256
	MaxPortsPerEntry      = 16
	MaxExpectedEgress     = 64
	MaxEgressTargetLen    = 253
	MaxNotesBytes         = 2000
	PromptDefaultMaxBytes = 2048
)

// ErrInvalid wraps every validation failure.
var ErrInvalid = errors.New("invalid host context")

// Target types accepted in expected_egress.
const (
	TargetDomain       = "domain"
	TargetDomainSuffix = "domain_suffix"
	TargetIP           = "raw_ip"
	TargetCIDR         = "cidr"

	// targetIPAlias is accepted on input and normalized to TargetIP.
	targetIPAlias = "ip"
)

// Service is one workload running on the host.
type Service struct {
	Name        string `json:"name" yaml:"name"`
	Ports       []int  `json:"ports,omitempty" yaml:"ports"`
	Description string `json:"description,omitempty" yaml:"description"`
}

// ExpectedEgress documents an outbound endpoint the host is expected to
// reach. Advisory only: it never enforces or bypasses egress policy.
type ExpectedEgress struct {
	Target     string `json:"target" yaml:"target"`
	TargetType string `json:"target_type" yaml:"target_type"`
	Proto      string `json:"proto" yaml:"proto"`
	Ports      []int  `json:"ports,omitempty" yaml:"ports"`
	Purpose    string `json:"purpose,omitempty" yaml:"purpose"`
}

// Context is the structured host context object.
type Context struct {
	Summary        string           `json:"summary,omitempty" yaml:"summary"`
	OS             string           `json:"os,omitempty" yaml:"os"`
	Owner          string           `json:"owner,omitempty" yaml:"owner"`
	Tags           []string         `json:"tags,omitempty" yaml:"tags"`
	Services       []Service        `json:"services,omitempty" yaml:"services"`
	ExpectedEgress []ExpectedEgress `json:"expected_egress,omitempty" yaml:"expected_egress"`
	TriageGuidance string           `json:"triage_guidance,omitempty" yaml:"triage_guidance"`
}

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// IsEmpty reports whether c carries no information.
func (c *Context) IsEmpty() bool {
	return c == nil || (c.Summary == "" && c.OS == "" && c.Owner == "" && len(c.Tags) == 0 &&
		len(c.Services) == 0 && len(c.ExpectedEgress) == 0 && c.TriageGuidance == "")
}

// Parse strictly decodes (unknown fields rejected, single object, size
// bounded) and normalizes raw JSON. Empty input or "null" yields an empty context.
func Parse(raw []byte) (*Context, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return &Context{}, nil
	}
	if len(raw) > 4*MaxSerializedBytes {
		return nil, invalidf("context exceeds %d bytes", MaxSerializedBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var c Context
	if err := dec.Decode(&c); err != nil {
		return nil, invalidf("%v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, invalidf("trailing data after context object")
	}
	if err := Normalize(&c); err != nil {
		return nil, err
	}
	return &c, nil
}

// ParseStored decodes a stored canonical context_json leniently (stored rows
// were validated on write); corrupt rows read back as empty.
func ParseStored(s string) *Context {
	var c Context
	if strings.TrimSpace(s) == "" || json.Unmarshal([]byte(s), &c) != nil {
		return &Context{}
	}
	return &c
}

// Canonical returns the canonical JSON encoding ("{}" for an empty context).
func Canonical(c *Context) string {
	if c.IsEmpty() {
		return "{}"
	}
	b, _ := json.Marshal(c)
	return string(b)
}

var (
	tagRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	tagSpaces = regexp.MustCompile(`[\s_]+`)
)

// Normalize validates and canonicalizes c in place.
func Normalize(c *Context) error {
	var err error
	if c.Summary, err = cleanText("summary", c.Summary, MaxSummaryRunes, true); err != nil {
		return err
	}
	if c.OS, err = cleanText("os", c.OS, MaxOSRunes, false); err != nil {
		return err
	}
	if c.Owner, err = cleanText("owner", c.Owner, MaxOwnerRunes, false); err != nil {
		return err
	}
	if c.TriageGuidance, err = cleanText("triage_guidance", c.TriageGuidance, MaxGuidanceRunes, true); err != nil {
		return err
	}
	if len(c.Tags) > MaxTags {
		return invalidf("at most %d tags", MaxTags)
	}
	seen := map[string]struct{}{}
	tags := make([]string, 0, len(c.Tags))
	for _, t := range c.Tags {
		n := strings.Trim(tagSpaces.ReplaceAllString(strings.ToLower(strings.TrimSpace(t)), "-"), "-")
		if n == "" {
			continue
		}
		if len(n) > MaxTagLen || !tagRe.MatchString(n) {
			return invalidf("tag %q must be a lowercase slug ([a-z0-9._-], <= %d chars)", t, MaxTagLen)
		}
		if _, dup := seen[n]; dup {
			continue
		}
		seen[n] = struct{}{}
		tags = append(tags, n)
	}
	sort.Strings(tags)
	c.Tags = nilIfEmpty(tags)

	if len(c.Services) > MaxServices {
		return invalidf("at most %d services", MaxServices)
	}
	for i := range c.Services {
		s := &c.Services[i]
		if s.Name, err = cleanText(fmt.Sprintf("services[%d].name", i), s.Name, MaxServiceNameRunes, false); err != nil {
			return err
		}
		if s.Name == "" {
			return invalidf("services[%d].name is required", i)
		}
		if s.Description, err = cleanText(fmt.Sprintf("services[%d].description", i), s.Description, MaxDescriptionRunes, false); err != nil {
			return err
		}
		if s.Ports, err = normPorts(fmt.Sprintf("services[%d].ports", i), s.Ports); err != nil {
			return err
		}
	}
	if len(c.Services) == 0 {
		c.Services = nil
	}

	if len(c.ExpectedEgress) > MaxExpectedEgress {
		return invalidf("at most %d expected_egress entries", MaxExpectedEgress)
	}
	for i := range c.ExpectedEgress {
		if err := normEgress(i, &c.ExpectedEgress[i]); err != nil {
			return err
		}
	}
	if len(c.ExpectedEgress) == 0 {
		c.ExpectedEgress = nil
	}
	if n := len(Canonical(c)); n > MaxSerializedBytes {
		return invalidf("serialized context is %d bytes, max %d", n, MaxSerializedBytes)
	}
	return nil
}

func normEgress(i int, e *ExpectedEgress) error {
	field := fmt.Sprintf("expected_egress[%d]", i)
	t := strings.TrimSpace(e.Target)
	if t == "" {
		return invalidf("%s.target is required", field)
	}
	if len(t) > MaxEgressTargetLen || !printable(t, false) {
		return invalidf("%s.target must be <= %d printable characters", field, MaxEgressTargetLen)
	}
	tt := strings.ToLower(strings.TrimSpace(e.TargetType))
	if tt == targetIPAlias {
		tt = TargetIP
	}
	if tt == "" {
		switch {
		case strings.Contains(t, "/"):
			tt = TargetCIDR
		case strings.HasPrefix(t, "*.") || strings.HasPrefix(t, "."):
			tt = TargetDomainSuffix
		default:
			if _, ok := domain.CanonicalIP(t); ok {
				tt = TargetIP
			} else {
				tt = TargetDomain
			}
		}
	}
	switch tt {
	case TargetIP:
		a, ok := domain.CanonicalIP(t)
		if !ok {
			return invalidf("%s.target %q is not an IP address", field, t)
		}
		t = a.String()
	case TargetCIDR:
		p, err := netip.ParsePrefix(t)
		if err != nil {
			return invalidf("%s.target %q is not a CIDR prefix", field, t)
		}
		t = p.Masked().String()
	case TargetDomain, TargetDomainSuffix:
		raw := t
		if tt == TargetDomainSuffix {
			raw = strings.TrimPrefix(strings.TrimPrefix(raw, "*"), ".")
		}
		n, err := domain.Normalize(raw)
		if err != nil {
			return invalidf("%s.target %q is not a valid domain: %v", field, t, err)
		}
		t = n
	default:
		return invalidf("%s.target_type must be one of domain, domain_suffix, raw_ip, cidr", field)
	}
	e.Target, e.TargetType = t, tt
	proto := strings.ToLower(strings.TrimSpace(e.Proto))
	switch proto {
	case "":
		proto = "any"
	case "any", "tcp", "udp", "icmp", "icmpv6":
	default:
		return invalidf("%s.proto must be any, tcp, udp, icmp or icmpv6", field)
	}
	e.Proto = proto
	var err error
	if e.Ports, err = normPorts(field+".ports", e.Ports); err != nil {
		return err
	}
	if (proto == "icmp" || proto == "icmpv6") && len(e.Ports) > 0 {
		return invalidf("%s.ports not allowed for %s", field, proto)
	}
	if e.Purpose, err = cleanText(field+".purpose", e.Purpose, MaxDescriptionRunes, false); err != nil {
		return err
	}
	return nil
}

func normPorts(field string, ports []int) ([]int, error) {
	if len(ports) > MaxPortsPerEntry {
		return nil, invalidf("%s: at most %d ports", field, MaxPortsPerEntry)
	}
	seen := map[int]struct{}{}
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return nil, invalidf("%s: port %d out of range 1-65535", field, p)
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Ints(out)
	return nilIfEmptyInts(out), nil
}

// cleanText trims s and enforces valid, printable UTF-8 bounded in runes.
// multiline permits '\n' and '\t'.
func cleanText(field, s string, maxRunes int, multiline bool) (string, error) {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	if !utf8.ValidString(s) {
		return "", invalidf("%s must be valid UTF-8", field)
	}
	if !printable(s, multiline) {
		return "", invalidf("%s contains control or bidirectional-override characters", field)
	}
	if utf8.RuneCountInString(s) > maxRunes {
		return "", invalidf("%s exceeds %d characters", field, maxRunes)
	}
	return s, nil
}

func printable(s string, multiline bool) bool {
	for _, r := range s {
		if multiline && (r == '\n' || r == '\t') {
			continue
		}
		if unicode.IsControl(r) || r == utf8.RuneError || isBidiControl(r) {
			return false
		}
	}
	return true
}

func isBidiControl(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F
}

// ValidateNotes bounds the legacy free-form hosts.notes field.
func ValidateNotes(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) > MaxNotesBytes {
		return "", invalidf("notes exceed %d bytes", MaxNotesBytes)
	}
	if !utf8.ValidString(s) || !printable(s, true) {
		return "", invalidf("notes contain invalid UTF-8 or control characters")
	}
	return s, nil
}

func nilIfEmpty(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}

func nilIfEmptyInts(s []int) []int {
	if len(s) == 0 {
		return nil
	}
	return s
}

// ForPrompt returns a bounded copy of c suitable for inclusion in an LLM
// prompt: long text fields are clamped and list entries dropped (egress
// first, then services, then tags) until the JSON encoding fits maxBytes.
// Returns nil for an empty context.
func ForPrompt(c *Context, maxBytes int) *Context {
	if c.IsEmpty() {
		return nil
	}
	if maxBytes <= 0 {
		maxBytes = PromptDefaultMaxBytes
	}
	out := Context{
		Summary:        clampRunes(c.Summary, 300),
		OS:             clampRunes(c.OS, 64),
		Owner:          clampRunes(c.Owner, 64),
		TriageGuidance: clampRunes(c.TriageGuidance, 600),
		Tags:           append([]string(nil), c.Tags...),
	}
	for i, s := range c.Services {
		if i >= 8 {
			break
		}
		out.Services = append(out.Services, Service{Name: s.Name, Ports: s.Ports, Description: clampRunes(s.Description, 80)})
	}
	for i, e := range c.ExpectedEgress {
		if i >= 16 {
			break
		}
		e.Purpose = clampRunes(e.Purpose, 80)
		out.ExpectedEgress = append(out.ExpectedEgress, e)
	}
	size := func() int { b, _ := json.Marshal(out); return len(b) }
	for size() > maxBytes {
		switch {
		case len(out.ExpectedEgress) > 0:
			out.ExpectedEgress = out.ExpectedEgress[:len(out.ExpectedEgress)-1]
		case len(out.Services) > 0:
			out.Services = out.Services[:len(out.Services)-1]
		case len(out.Tags) > 0:
			out.Tags = out.Tags[:len(out.Tags)-1]
		case out.TriageGuidance != "":
			out.TriageGuidance = clampRunes(out.TriageGuidance, utf8.RuneCountInString(out.TriageGuidance)/2)
		default:
			out.Summary = clampRunes(out.Summary, utf8.RuneCountInString(out.Summary)/2)
			if out.Summary == "" {
				return &out
			}
		}
	}
	return &out
}

func clampRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}
