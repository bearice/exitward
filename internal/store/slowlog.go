package store

import (
	"context"
	"errors"
	"log/slog"
	"time"
)

// SlowQueryThreshold is the duration at or above which LogSlowQuery warns.
const SlowQueryThreshold = 500 * time.Millisecond

// LogSlowQuery emits a structured WARN for a store read that took at least
// SlowQueryThreshold or hit a context deadline, and reports whether it did.
// Only the operation name, driver, timing, row count, whether a target
// filter was present and the error are logged: never query values.
func LogSlowQuery(op, driver string, dur time.Duration, hasTarget bool, rows int, err error) bool {
	if dur < SlowQueryThreshold && !errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	attrs := []any{"op", op, "driver", driver, "duration_ms", dur.Milliseconds(), "has_target", hasTarget, "rows", rows}
	if err != nil {
		attrs = append(attrs, "err", err.Error())
	}
	slog.Warn("slow sql query", attrs...)
	return true
}
