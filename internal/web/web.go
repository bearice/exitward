// Package web embeds the Exitward Web Console.
//
// The console is a React + TypeScript + Vite application whose sources live
// in web/ at the repository root. `npm run build` (in web/) writes the
// production bundle to internal/web/dist, which is committed so that
// `go build` and the Nix buildGoModule derivation work offline without a
// Node toolchain. CI rebuilds it and fails if the committed copy drifts.
package web

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed all:dist
var assets embed.FS

// contentSecurityPolicy is strict: the console needs no third-party origins,
// no inline scripts and no framing.
const contentSecurityPolicy = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

// dist returns the embedded build output rooted at dist/.
func dist() fs.FS {
	sub, err := fs.Sub(assets, "dist")
	if err != nil {
		panic("web: embedded dist missing: " + err.Error())
	}
	return sub
}

// Handler serves the embedded console. Vite emits content-hashed file names
// under assets/, so those are immutable and cached for a year; everything
// else (index.html at "/") must be revalidated so upgrades take effect
// immediately (embed.FS files carry no modtime).
func Handler() http.Handler {
	files := http.FileServer(http.FS(dist()))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		if strings.HasPrefix(r.URL.Path, "/assets/") {
			h.Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			h.Set("Cache-Control", "no-cache")
		}
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		files.ServeHTTP(w, r)
	})
}
