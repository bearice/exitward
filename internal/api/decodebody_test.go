package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestDecodeBodyRequiresObject pins the write-body contract shared by every
// REST write (including DELETE /api/v1/hosts/{net}/{host}): an empty or
// whitespace-only body is `{}`, anything else must be exactly one JSON
// object with known fields and no trailing data.
func TestDecodeBodyRequiresObject(t *testing.T) {
	decode := func(body string) (bool, int, hostDeleteBody) {
		r := httptest.NewRequest(http.MethodDelete, "/api/v1/hosts/net/host", strings.NewReader(body))
		w := httptest.NewRecorder()
		var dst hostDeleteBody
		ok := decodeBody(w, r, &dst)
		if ok {
			return true, 0, dst
		}
		return false, w.Code, dst
	}
	for _, body := range []string{"", "   ", "\n\t", "{}", " {} "} {
		if ok, code, dst := decode(body); !ok || dst.ExpectedUpdatedAt != nil || dst.ExpectedStateVersion != nil {
			t.Fatalf("body %q: want accepted empty object, got ok=%v code=%d dst=%+v", body, ok, code, dst)
		}
	}
	ok, code, dst := decode(`{"expected_updated_at":"2025-01-02T00:00:00Z","expected_state_version":7,"reason":"retire"}`)
	if !ok || dst.ExpectedUpdatedAt == nil || !dst.ExpectedUpdatedAt.Equal(time.Date(2025, 1, 2, 0, 0, 0, 0, time.UTC)) ||
		dst.ExpectedStateVersion == nil || *dst.ExpectedStateVersion != 7 || dst.Reason != "retire" {
		t.Fatalf("object body: ok=%v code=%d dst=%+v", ok, code, dst)
	}
	for _, body := range []string{`null`, ` null `, "null\n", `[]`, `[{}]`, `"x"`, `0`, `true`, `false`,
		`{"bogus":1}`, `{} {}`, `{}x`, `{`} {
		if ok, code, _ := decode(body); ok || code != http.StatusBadRequest {
			t.Fatalf("body %q: want 400, got ok=%v code=%d", body, ok, code)
		}
	}
}
