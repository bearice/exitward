package api

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// captureSlog routes the default slog logger to a buffer for one test.
func captureSlog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

func TestSlowRequestLogger(t *testing.T) {
	buf := captureSlog(t)
	h := slowRequests(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			time.Sleep(30 * time.Millisecond)
			w.WriteHeader(http.StatusTeapot)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}), 20*time.Millisecond)

	req := httptest.NewRequest(http.MethodGet, "/fast?token=s3cr3t", nil)
	req.Header.Set("Authorization", "Bearer s3cr3t")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if buf.Len() != 0 {
		t.Fatalf("fast request logged: %s", buf)
	}

	req = httptest.NewRequest(http.MethodGet, "/slow?target=example.com&token=s3cr3t", nil)
	req.Header.Set("Authorization", "Bearer s3cr3t")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	out := buf.String()
	if rec.Code != http.StatusTeapot {
		t.Fatalf("status not passed through: %d", rec.Code)
	}
	for _, want := range []string{"level=WARN", `msg="slow http request"`, "method=GET", "path=/slow", "status=418", "duration_ms="} {
		if !strings.Contains(out, want) {
			t.Fatalf("slow request log lacks %q: %s", want, out)
		}
	}
	for _, leak := range []string{"s3cr3t", "Bearer", "example.com", "token"} {
		if strings.Contains(out, leak) {
			t.Fatalf("slow request log leaks %q: %s", leak, out)
		}
	}

	// Event streams are long-lived by design and never logged.
	buf.Reset()
	req = httptest.NewRequest(http.MethodGet, "/slow", nil)
	req.Header.Set("Accept", "text/event-stream")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if buf.Len() != 0 {
		t.Fatalf("event stream logged: %s", buf)
	}
	if SlowRequestThreshold != 500*time.Millisecond {
		t.Fatalf("SlowRequestThreshold = %s", SlowRequestThreshold)
	}
}
