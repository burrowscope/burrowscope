// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"compress/gzip"
	"context"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// contentSecurityPolicy allows only same-origin scripts, styles and fetches.
// No inline script or style is permitted, so injected markup cannot run.
const contentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; font-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// securityHeaders sets the headers every response gets; hsts (network
// mode with a trusted certificate) adds Strict-Transport-Security.
func securityHeaders(next http.Handler, hsts bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		if hsts {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cross-Origin-Embedder-Policy", "require-corp")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// staleWorker is the script served in place of any service worker a
// browser fetches from this origin. BurrowScope has none, so such a worker
// was registered by another program that served a page on this port while
// BurrowScope wasn't running; it would see every page load (the private
// link included) and could stand in for the app. Browsers keep a worker
// whose update check answers 404, but replace it with a script that
// answers 200: this one takes over at once, unregisters itself and
// reloads the tabs it controls, which then load the real app.
const staleWorker = `// BurrowScope has no service worker: this one removes the one found here.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    await self.registration.unregister();
    for (const client of await self.clients.matchAll({ type: 'window' })) client.navigate(client.url);
  })());
});
`

// removeWorkers answers a browser's fetch of a service-worker script (the
// Service-Worker: script header; registration and update checks send it,
// for whatever path the worker was registered with) with staleWorker,
// instead of the 404 that would leave the worker in place. A page can't
// make a cross-origin request with that header without a CORS preflight,
// which fails, and the answer is the same constant script for everyone,
// so it opens nothing. Clear-Site-Data "cache" also drops pages and
// scripts that program left in the browser's cache for this origin
// (BurrowScope's own responses are never cached). Not "storage": in
// Chrome that deletes the registration before this worker can run, so
// the tab the old worker controls stays under it instead of reloading.
func (s *Server) removeWorkers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Service-Worker") != "script" || r.Method != http.MethodGet {
			next.ServeHTTP(w, r)
			return
		}
		s.log.Info("removing a service worker that another program left on this port", "path", r.URL.Path)
		h := w.Header()
		h.Set("Content-Type", "text/javascript; charset=utf-8")
		// The worker may have been registered with a scope above its
		// script's folder; without this the update would fail and the
		// browser would keep the old worker.
		h.Set("Service-Worker-Allowed", "/")
		h.Set("Clear-Site-Data", `"cache"`)
		_, _ = io.WriteString(w, staleWorker)
	})
}

// hostCheck rejects requests whose Host header is not this server's own
// loopback address. This defeats DNS rebinding, where an attacker's domain
// is re-pointed at 127.0.0.1 so their page becomes "same origin" with us.
func (s *Server) hostCheck(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.hosts[r.Host] {
			http.Error(w, "unexpected Host header", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// originGuard refuses API requests from other origins and non-JSON bodies.
func (s *Server) originGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Browsers label cross-site and same-site (other port on this host)
		// requests; only same-origin or user-initiated ones are accepted.
		switch r.Header.Get("Sec-Fetch-Site") {
		case "", "same-origin", "none":
		default:
			writeError(w, http.StatusForbidden, "cross-origin request refused")
			return
		}
		if o := r.Header.Get("Origin"); o != "" && !s.origins[o] {
			writeError(w, http.StatusForbidden, "cross-origin request refused")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			// JSON-only bodies: a cross-site <form> cannot send this type.
			if ct := r.Header.Get("Content-Type"); r.ContentLength != 0 && !strings.HasPrefix(ct, "application/json") {
				writeError(w, http.StatusUnsupportedMediaType, "request body must be application/json")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// tokenGuard requires the per-run bearer token.
func (s *Server) tokenGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.logins != nil {
			token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			user, ok := s.logins.user(token, s.now())
			if !ok {
				// Don't wait for the rest of an unauthenticated body.
				w.Header().Set("Connection", "close")
				writeError(w, http.StatusUnauthorized, "not signed in, or your session has ended: sign in again")
				return
			}
			s.lastSeen.Store(s.now().UnixNano())
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey{}, user)))
			return
		}
		if !s.validToken(r) {
			writeError(w, http.StatusUnauthorized, "not signed in: open BurrowScope with the link printed in its terminal window")
			return
		}
		s.lastSeen.Store(s.now().UnixNano())
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// accessLog logs method, path and status. The query string is left out on
// purpose so nothing sensitive ends up in logs.
func accessLog(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if quietPaths[r.URL.Path] && rec.status < 400 {
			return
		}
		log.Debug("http", "method", r.Method, "path", r.URL.Path, "status", rec.status, "took", time.Since(start).Round(time.Millisecond))
	})
}

// gzipped compresses next's response when the client accepts gzip: views
// of a large scan are tens of megabytes of JSON. It is only for responses
// of scan data. A response that carries a secret (the token from
// /api/session or /api/login) is never compressed: with text an attacker
// controls (a VM name) in the same compressed body, its size would give
// the secret away a guess at a time (BREACH). Scan data travels only after
// the token check, and the token is in the request, never in these
// responses.
func gzipped(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Accept-Encoding")
		if !acceptsGzip(r.Header.Values("Accept-Encoding")) {
			next(w, r)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		gz, _ := gzip.NewWriterLevel(w, gzip.BestSpeed) // a valid level: no error
		defer func() { _ = gz.Close() }()
		next(&gzipWriter{ResponseWriter: w, gz: gz}, r)
	}
}

// acceptsGzip reports whether Accept-Encoding allows gzip (q above 0).
func acceptsGzip(values []string) bool {
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			name, params, _ := strings.Cut(part, ";")
			if !strings.EqualFold(strings.TrimSpace(name), "gzip") {
				continue
			}
			q := 1.0
			if k, val, ok := strings.Cut(strings.TrimSpace(params), "="); ok && strings.EqualFold(strings.TrimSpace(k), "q") {
				f, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
				if err != nil {
					continue
				}
				q = f
			}
			if q > 0 {
				return true
			}
		}
	}
	return false
}

// gzipWriter sends what is written through gz.
type gzipWriter struct {
	http.ResponseWriter
	gz *gzip.Writer
}

func (g *gzipWriter) WriteHeader(code int) {
	g.Header().Del("Content-Length") // of the uncompressed body
	g.ResponseWriter.WriteHeader(code)
}

func (g *gzipWriter) Write(b []byte) (int, error) { return g.gz.Write(b) }

func (g *gzipWriter) Unwrap() http.ResponseWriter { return g.ResponseWriter }
