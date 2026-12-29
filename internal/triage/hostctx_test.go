package triage

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/hostctx"
)

// TestHostContextRedactedUnlessOptedIn proves structured host context only
// reaches the model when include_host_context / include_host_notes is set,
// bounded, and framed as advisory in the system prompt.
func TestHostContextRedactedUnlessOptedIn(t *testing.T) {
	var userMsg, sysMsg string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct{ Role, Content string } `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		for _, m := range req.Messages {
			if m.Role == "user" {
				userMsg = m.Content
			} else {
				sysMsg = m.Content
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{
			"content": `{"recommended_action":"escalate","risk_score":40,"confidence":0.5,"reasoning":"ok","evidence_refs":["host_context"]}`}}}})
	}))
	defer srv.Close()
	hc := &hostctx.Context{Summary: "CI-BUILD-SERVER-MARKER", TriageGuidance: strings.Repeat("g", 2000),
		ExpectedEgress: []hostctx.ExpectedEgress{{Target: "example.com", TargetType: "domain", Proto: "tcp"}}}
	in := Input{ReviewID: "r", EvidenceDigest: "d", HostRole: "server", HostNotes: "NOTE-MARKER", TargetType: "domain", Target: "x.example.org",
		L4Proto: "tcp", DstPort: 443, TriggerReasons: []string{"new_domain"}, HostContext: hc}
	run := func(cfg config.LLMConfig) string {
		t.Helper()
		cfg.Enabled, cfg.BaseURL, cfg.Model, cfg.StructuredOutputMode, cfg.TimeoutSec, cfg.MaxOutputTokens, cfg.DailyBudgetRequests =
			true, srv.URL+"/v1", "m", "json_object", 5, 128, 10
		if _, err := NewClient(cfg).Assess(context.Background(), in); err != nil {
			t.Fatal(err)
		}
		return userMsg
	}
	if got := run(config.LLMConfig{}); strings.Contains(got, "CI-BUILD-SERVER-MARKER") || strings.Contains(got, "host_context") || strings.Contains(got, "NOTE-MARKER") {
		t.Fatalf("default must redact host context and notes: %s", got)
	}
	got := run(config.LLMConfig{IncludeHostContext: true})
	if !strings.Contains(got, "CI-BUILD-SERVER-MARKER") || strings.Contains(got, "NOTE-MARKER") {
		t.Fatalf("include_host_context must add context but keep notes redacted: %s", got)
	}
	var parsed struct {
		HostContext json.RawMessage `json:"host_context"`
	}
	if err := json.Unmarshal([]byte(got), &parsed); err != nil || len(parsed.HostContext) > hostctx.PromptDefaultMaxBytes {
		t.Fatalf("host_context not bounded: %d bytes (%v)", len(parsed.HostContext), err)
	}
	if !strings.Contains(sysMsg, "ADVISORY") || !strings.Contains(sysMsg, "never override threat-intel") {
		t.Fatalf("system prompt must frame host_context as advisory: %s", sysMsg)
	}
	if got := run(config.LLMConfig{IncludeHostNotes: true}); !strings.Contains(got, "CI-BUILD-SERVER-MARKER") || !strings.Contains(got, "NOTE-MARKER") {
		t.Fatalf("include_host_notes also enables host context: %s", got)
	}
}
