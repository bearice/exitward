package triage

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/store"
)

func TestOpenAICompatibleTriageAndValidation(t *testing.T) {
	var seenBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		b, _ := json.Marshal(req)
		seenBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"finish_reason": "stop",
				"message": map[string]any{
					"content": `{"recommended_action":"escalate","risk_score":88,"confidence":0.91,"reasoning":"Raw IP egress on protected server requires human verification.","evidence_refs":["target","trigger_reasons"]}`,
				},
			}},
		})
	}))
	defer srv.Close()

	// IncludeHostNotes omitted -> defaults to false (host notes redacted by default!).
	client := NewClient(config.LLMConfig{
		Enabled:              true,
		BaseURL:              srv.URL + "/v1",
		Model:                "test-model",
		StructuredOutputMode: "json_schema",
		TimeoutSec:           5,
		MaxOutputTokens:      256,
		DailyBudgetRequests:  1,
	})

	rec, err := client.Assess(context.Background(), Input{
		ReviewID:       "rev-1",
		EvidenceDigest: "abc123",
		HostRole:       "server",
		HostProtected:  true,
		HostNotes:      "SECRET-INTERNAL-HOST-NOTE",
		TargetType:     "raw_ip",
		Target:         "198.51.100.72",
		L4Proto:        "tcp",
		DstPort:        443,
		TriggerReasons: []string{"raw_ip"},
	})
	if err != nil {
		t.Fatalf("Assess failed: %v", err)
	}
	if strings.Contains(seenBody, "SECRET-INTERNAL-HOST-NOTE") {
		t.Fatalf("expected host notes to be redacted by default")
	}
	if rec.RecommendedAction != "escalate" || rec.RiskScore != 88 {
		t.Fatalf("unexpected assessment: %+v", rec)
	}

	if _, err := client.Assess(context.Background(), Input{ReviewID: "rev-2"}); err != ErrBudgetExceeded {
		t.Fatalf("expected ErrBudgetExceeded, got %v", err)
	}
}

func TestValidateVerdictJSONRejectsInvalidOutputs(t *testing.T) {
	bad := []string{
		`{"recommended_action":"approve","risk_score":10,"confidence":0.9,"reasoning":"ok","evidence_refs":[],"extra":true}`,
		`{"recommended_action":"approve","risk_score":10,"confidence":0.9,"reasoning":"ok","evidence_refs":[]}{"trailing":1}`,
		`{"recommended_action":"approve","recommended_action":"deny","risk_score":10,"confidence":0.9,"reasoning":"ok","evidence_refs":[]}`,
		`{"recommended_action":"approve","risk_score":10,"confidence":0.9,"reasoning":"ok"}`,
		`{"recommended_action":"approve","risk_score":10,"confidence":0.9,"reasoning":"ok","evidence_refs":["invented_field"]}`,
		`{"recommended_action":"auto_allow","risk_score":10,"confidence":0.9,"reasoning":"ok","evidence_refs":[]}`,
		`{"recommended_action":"deny","risk_score":150,"confidence":0.9,"reasoning":"ok","evidence_refs":[]}`,
		`{"recommended_action":"deny","risk_score":50,"confidence":1.5,"reasoning":"ok","evidence_refs":[]}`,
		`{"recommended_action":"deny","risk_score":50,"confidence":0.5,"reasoning":"","evidence_refs":[]}`,
	}
	for _, s := range bad {
		if _, err := ValidateVerdictJSON(s); err == nil {
			t.Errorf("expected ValidateVerdictJSON to reject %s", s)
		}
	}
}

func TestAssessInjectsSanitizedEnrichmentContext(t *testing.T) {
	var userContent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		for _, m := range req.Messages {
			if m.Role == "user" {
				userContent = m.Content
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{
			"content": `{"recommended_action":"block","risk_score":95,"confidence":0.8,"reasoning":"TI match on target.","evidence_refs":["enrichment","target"]}`}}}})
	}))
	defer srv.Close()
	client := NewClient(config.LLMConfig{Enabled: true, BaseURL: srv.URL, Model: "m", TimeoutSec: 5, MaxOutputTokens: 128, DailyBudgetRequests: 5})

	age := 3
	rec := &store.EnrichmentRecord{TargetType: "domain", Target: "example.org", ASN: "AS64500", Org: "Org\nWith\x00Controls " + strings.Repeat("x", 300),
		DomainAgeDays: &age, Registrar: "Example Registrar", RDAPServer: "https://rdap.internal.invalid/", LastError: "SECRET-LAST-ERROR",
		TIMatchesJSON: `[{"indicator":"bad.example.org","kind":"domain_suffix","feed":"secret-feed-name.txt"}]`}
	enr := BuildEnrichmentContext(rec)
	if enr == nil || enr.ASN != "AS64500" || enr.DomainAgeDays == nil || *enr.DomainAgeDays != 3 || len(enr.TIMatches) != 1 {
		t.Fatalf("enrichment context=%+v", enr)
	}
	if BuildEnrichmentContext(&store.EnrichmentRecord{Status: "unavailable", TIMatchesJSON: "[]"}) != nil || BuildEnrichmentContext(nil) != nil {
		t.Fatal("empty enrichment must be omitted")
	}
	// Assess re-sanitizes whatever the caller passes.
	enr.TIMatches = append(enr.TIMatches, make([]string, 20)...)
	for i := range enr.TIMatches[1:] {
		enr.TIMatches[i+1] = "ip:198.51.100.1"
	}
	if _, err := client.Assess(context.Background(), Input{ReviewID: "r", EvidenceDigest: "d", HostNotes: "SECRET-NOTE",
		TargetType: "domain", Target: "a.bad.example.org", Enrichment: enr}); err != nil {
		t.Fatalf("Assess: %v", err)
	}
	var sent Input
	if err := json.Unmarshal([]byte(userContent), &sent); err != nil {
		t.Fatalf("user content is not the Input JSON: %v", err)
	}
	if sent.Enrichment == nil || sent.Enrichment.ASN != "AS64500" || sent.Enrichment.Registrar != "Example Registrar" ||
		sent.Enrichment.TIMatches[0] != "domain_suffix:bad.example.org" || len(sent.Enrichment.TIMatches) != maxEnrichmentTIMatches {
		t.Fatalf("enrichment not injected/bounded: %+v", sent.Enrichment)
	}
	if n := len([]rune(sent.Enrichment.Org)); n != maxEnrichmentFieldRunes || strings.ContainsAny(sent.Enrichment.Org, "\n\x00") {
		t.Fatalf("org not sanitized (%d runes): %q", n, sent.Enrichment.Org)
	}
	for _, leak := range []string{"SECRET-NOTE", "SECRET-LAST-ERROR", "rdap.internal.invalid", "secret-feed-name"} {
		if strings.Contains(userContent, leak) {
			t.Fatalf("model input leaked %q: %s", leak, userContent)
		}
	}
}
