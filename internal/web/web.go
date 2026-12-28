package web

import (
	"embed"
	"net/http"
)

//go:embed index.html app.css app.js
var assets embed.FS

// Handler serves the embedded console. embed.FS files carry no modtime, so
// browsers cannot revalidate them; force revalidation so upgrades take effect
// immediately, and apply a strict CSP since the UI needs no third-party origins.
func Handler() http.Handler {
	fs := http.FileServer(http.FS(assets))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-cache")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		fs.ServeHTTP(w, r)
	})
}
