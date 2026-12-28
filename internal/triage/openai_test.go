package triage

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bearice/exitward/internal/config"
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
