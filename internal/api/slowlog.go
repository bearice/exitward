package api

import (
	"log/slog"
	"net/http"
	"strings"
	"time"
)

// SlowRequestThreshold is the duration at or above which a request is logged
// as slow.
const SlowRequestThreshold = 500 * time.Millisecond

// slowRequests wraps next with a WARN log for requests taking at least
// threshold. Only method, path (no query string), status and duration are
// logged: never headers (Authorization), query parameters or bodies.
// Event-stream requests are long-lived by design and are skipped.
func slowRequests(next http.Handler, threshold time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		if dur := time.Since(start); dur >= threshold {
			status := rec.status
			if status == 0 {
				status = http.StatusOK
			}
			slog.Warn("slow http request", "method", r.Method, "path", r.URL.Path, "status", status, "duration_ms", dur.Milliseconds())
		}
	})
}

// statusRecorder captures the response status code.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }
