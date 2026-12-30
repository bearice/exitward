package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestLogSlowQuery(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	if LogSlowQuery("list_flow_timeline", "sqlite", SlowQueryThreshold-time.Millisecond, true, 3, nil) || buf.Len() != 0 {
		t.Fatalf("fast query logged: %s", buf.String())
	}
	if !LogSlowQuery("list_flow_timeline", "sqlite", 750*time.Millisecond, true, 12, nil) {
		t.Fatal("slow query not logged")
	}
	out := buf.String()
	for _, want := range []string{"level=WARN", `msg="slow sql query"`, "op=list_flow_timeline", "driver=sqlite", "duration_ms=750", "has_target=true", "rows=12"} {
		if !strings.Contains(out, want) {
			t.Fatalf("slow query log lacks %q: %s", want, out)
		}
	}
	if strings.Contains(out, "err=") {
		t.Fatalf("nil error logged: %s", out)
	}
	// A deadline is always logged, even when it fired early.
	buf.Reset()
	if !LogSlowQuery("lookup_peer_flows", "postgres", time.Millisecond, false, 0, fmt.Errorf("query: %w", context.DeadlineExceeded)) {
		t.Fatal("deadline not logged")
	}
	if out := buf.String(); !strings.Contains(out, "op=lookup_peer_flows") || !strings.Contains(out, "driver=postgres") || !strings.Contains(out, "deadline exceeded") {
		t.Fatalf("deadline log: %s", out)
	}
	buf.Reset()
	if LogSlowQuery("lookup_peer_flows", "postgres", time.Millisecond, false, 0, errors.New("other")) || buf.Len() != 0 {
		t.Fatalf("fast non-deadline error logged: %s", buf.String())
	}
}
