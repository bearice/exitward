package eval

import (
	"testing"
	"time"
)

func TestMandatoryDenyBeatsHostAllow(t *testing.T) {
	now := time.Now().UTC()
	exp := now.Add(time.Hour)
	host := HostContext{
		ID:        "srv-01",
		NetworkID: "net-a",
		Role:      "server",
		Mode:      "enforce_whitelist",
		Protected: true,
	}

	rules := []PolicyRule{
		{
			ID:        "role-deny-1",
			NetworkID: "net-a",
			ScopeType: "role",
			ScopeID:   "server",
			Action:    "deny",
			MatchType: "suffix_domain",
			Pattern:   "*.bad.example",
			L4Proto:   "any",
			Enabled:   true,
		},
		{
			ID:        "host-temp-allow-1",
			NetworkID: "net-a",
			ScopeType: "host",
			ScopeID:   "srv-01",
			Action:    "allow",
			MatchType: "exact_domain",
			Pattern:   "c2.bad.example",
			L4Proto:   "tcp",
			DstPort:   443,
			ExpiresAt: &exp,
			Enabled:   true,
		},
	}

	dec := Evaluate(Query{
		Host:       host,
		TargetType: "domain",
		Target:     "c2.bad.example",
		L4Proto:    "tcp",
		DstPort:    443,
		Now:        now,
	}, rules)
	if dec.Verdict != "deny" || dec.MatchedRuleID != "role-deny-1" {
		t.Fatalf("expected mandatory role deny to beat host allow, got %+v", dec)
	}

	// Only an explicit override_allow can override a mandatory deny.
	rules = append(rules, PolicyRule{
		ID:        "override-1",
		NetworkID: "net-a",
		ScopeType: "host",
		ScopeID:   "srv-01",
		Action:    "override_allow",
		MatchType: "exact_domain",
		Pattern:   "c2.bad.example",
		L4Proto:   "tcp",
		DstPort:   443,
		Enabled:   true,
	})
	dec = Evaluate(Query{
		Host:       host,
		TargetType: "domain",
		Target:     "c2.bad.example",
		L4Proto:    "tcp",
		DstPort:    443,
		Now:        now,
	}, rules)
	if dec.Verdict != "allow" || dec.MatchedRuleID != "override-1" {
		t.Fatalf("expected explicit override_allow to win, got %+v", dec)
	}
}

func TestSuffixBoundaryMatching(t *testing.T) {
	host := HostContext{ID: "h1", NetworkID: "n1", Role: "server", Mode: "enforce_whitelist"}
	rules := []PolicyRule{{
		ID:        "allow-sub",
		NetworkID: "n1",
		ScopeType: "host",
		ScopeID:   "h1",
		Action:    "allow",
		MatchType: "suffix_domain",
		Pattern:   "*.example.com",
		L4Proto:   "tcp",
		DstPort:   443,
		Enabled:   true,
	}}

	cases := []struct {
		target string
		want   string
	}{
		{"api.example.com", "allow"},
		{"a.b.example.com", "allow"},
		{"notexample.com", "deny"},
		{"example.com", "deny"},
	}
	for _, tc := range cases {
		dec := Evaluate(Query{Host: host, TargetType: "domain", Target: tc.target, L4Proto: "tcp", DstPort: 443}, rules)
		if dec.Verdict != tc.want {
			t.Errorf("target %s: got %s, want %s", tc.target, dec.Verdict, tc.want)
		}
	}
}
