// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/burrowscope/burrowscope/edition"
	"github.com/burrowscope/burrowscope/internal/logbuf"
)

// closedPort is a loopback address nothing listens on.
func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func connectBody(server string) string {
	return `{"server":"` + server + `","username":"ro","password":"pw"}`
}

// The connect error's detail hidden from the response must not reach
// browsers another way: in network mode /api/logs serves no log (it would
// also show other users' addresses and vCenter usernames), only a note
// that the log is on the server. Local mode keeps the live log.
func TestNetworkModeServesNoLog(t *testing.T) {
	addr := closedPort(t)
	var out bytes.Buffer
	logs := logbuf.New()
	n := newNetServer(t, func(c *Config) {
		c.Log = slog.New(logs.Handler(slog.NewTextHandler(&out, nil)))
		c.Logs = logs
	})
	tok := n.login(t, "alice")
	n.call(http.MethodPost, "/api/connect", connectBody(addr), tok)
	w := n.call(http.MethodGet, "/api/logs?after=0", "", tok)
	if w.Code != http.StatusOK || strings.Contains(strings.ToLower(w.Body.String()), "refused") ||
		!strings.Contains(w.Body.String(), `"entries":[]`) || !strings.Contains(w.Body.String(), `"serverLog":true`) {
		t.Errorf("network mode /api/logs: %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(out.String(), "refused") {
		t.Errorf("the detail should be in the server's own log: %s", out.String())
	}

	local := New(Config{
		Port: testPort, Token: testToken, Static: fstest.MapFS{},
		Log: slog.New(logs.Handler(slog.NewTextHandler(io.Discard, nil))), Logs: logs,
	})
	do(t, local, req{method: http.MethodPost, path: "/api/connect", body: connectBody(addr)})
	if w := do(t, local, req{path: "/api/logs?after=0"}); !strings.Contains(strings.ToLower(w.Body.String()), "refused") {
		t.Errorf("local mode keeps the log: %s", w.Body.String())
	}
}

// In network mode a failed connect says only that it failed: the detail
// ("connection refused", a TLS error) would let anyone signed in map what
// listens where on the server's network. The detail goes to the log.
// Local mode keeps it: the person there owns the network view anyway.
func TestNetworkConnectErrorsAreGeneric(t *testing.T) {
	addr := closedPort(t)
	var logs bytes.Buffer
	n := newNetServer(t, func(c *Config) { c.Log = slog.New(slog.NewTextHandler(&logs, nil)) })
	tok := n.login(t, "alice")
	w := n.call(http.MethodPost, "/api/connect", connectBody(addr), tok)
	if w.Code != http.StatusBadGateway || strings.Contains(strings.ToLower(w.Body.String()), "refused") ||
		!strings.Contains(w.Body.String(), "Could not connect") {
		t.Errorf("network mode: %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(logs.String(), "refused") {
		t.Errorf("the detail should be in the log: %s", logs.String())
	}

	local := newTestServer(t)
	w = do(t, local, req{method: http.MethodPost, path: "/api/connect", body: connectBody(addr)})
	if w.Code != http.StatusBadGateway || !strings.Contains(strings.ToLower(w.Body.String()), "refused") {
		t.Errorf("local mode keeps the detail: %d %s", w.Code, w.Body.String())
	}
}

// What a person can act on stays: a timeout, or a cancelled scan.
func TestNetworkConnectErrorsKeepTimeouts(t *testing.T) {
	n := newNetServer(t)
	w := httptest.NewRecorder()
	host{n.s}.WriteConnectError(w, context.DeadlineExceeded)
	if !strings.Contains(w.Body.String(), "took too long") {
		t.Errorf("timeout: %s", w.Body.String())
	}
	w = httptest.NewRecorder()
	host{n.s}.WriteConnectError(w, errors.New("dial tcp 10.0.0.5:22: connect: connection refused"))
	if strings.Contains(w.Body.String(), "10.0.0.5") || strings.Contains(w.Body.String(), "refused") {
		t.Errorf("an edition's connect error leaks the detail: %s", w.Body.String())
	}
}

// With an allowlist, network mode connects only to the servers on it,
// through the connect form and through an edition's Host.Connect alike.
func TestNetworkAllowedServers(t *testing.T) {
	n := newNetServer(t, func(c *Config) {
		c.Network.Servers = []string{"vc1.example.com", "10.0.0.9:8443"}
	})
	tok := n.login(t, "alice")
	for _, refused := range []string{"evil.example.com", "vc1.example.com:8443", "10.0.0.9", "10.0.0.10:8443", "vc1.example.com.evil.net"} {
		w := n.call(http.MethodPost, "/api/connect", connectBody(refused), tok)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "vc1.example.com, 10.0.0.9:8443") {
			t.Errorf("%s: %d %s", refused, w.Code, w.Body.String())
		}
	}
	// Allowed (any case, the default port written or not): past the
	// allowlist, so the connect itself is tried (and fails here).
	for _, allowed := range []string{"VC1.example.com", "vc1.example.com:443", "vc1.example.com:0443", "10.0.0.9:8443", "10.0.0.9:08443"} {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		_, err := host{n.s}.Connect(ctx, edition.Credentials{Server: allowed, Username: "ro", Password: "pw"})
		cancel()
		if errors.As(err, new(*serverNotAllowedError)) {
			t.Errorf("%s refused: %v", allowed, err)
		}
	}
	_, err := host{n.s}.Connect(context.Background(), edition.Credentials{Server: "evil.example.com", Username: "ro", Password: "pw"})
	if !errors.Is(err, edition.ErrServerNotAllowed) {
		t.Errorf("an edition can't tell the refusal apart: %v", err)
	}
	w := httptest.NewRecorder()
	host{n.s}.WriteConnectError(w, err)
	if w.Code != http.StatusForbidden {
		t.Errorf("Host.Connect to a server not allowed: %v, answered %d", err, w.Code)
	}
}

// An allowlist whose entries are all bad allows nothing (fail closed).
func TestBadAllowlistAllowsNothing(t *testing.T) {
	n := newNetServer(t, func(c *Config) { c.Network.Servers = []string{"https://nope"} })
	if err := n.s.serverAllowed("vc1.example.com"); err == nil {
		t.Error("a bad-only allowlist allowed a server")
	}
}

// Local mode has no allowlist, even if one were set.
func TestAllowedServersAreNetworkModeOnly(t *testing.T) {
	s := newTestServer(t)
	if err := s.serverAllowed("anything.example.com"); err != nil {
		t.Error(err)
	}
}

func TestCheckServers(t *testing.T) {
	if err := CheckServers([]string{"vc1.example.com", "10.0.0.9:8443"}); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"", "https://vc1", "vc1/sdk", "a b", "vc1:99999"} {
		if err := CheckServers([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// At most maxImports scan files are read at once: each may be hundreds of
// megabytes in memory, and in network mode anyone signed in may upload.
func TestImportsAreLimited(t *testing.T) {
	s := newTestServer(t)
	var held []*io.PipeWriter
	done := make(chan int, maxImports)
	for range maxImports {
		pr, pw := io.Pipe()
		held = append(held, pw)
		r := httptest.NewRequest(http.MethodPost, "http://"+testHost+"/api/import", pr)
		r.Host = testHost
		r.Header.Set("Authorization", "Bearer "+testToken)
		r.Header.Set("Content-Type", "application/json")
		go func() {
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, r)
			done <- w.Code
		}()
	}
	// Wait until both are reading their bodies.
	deadline := time.Now().Add(5 * time.Second)
	for len(s.imports) < maxImports && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	// A third is refused at once, not queued behind them.
	third := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		third <- do(t, s, req{method: http.MethodPost, path: "/api/import", body: `{"schemaVersion":1}`})
	}()
	select {
	case w := <-third:
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" {
			t.Errorf("a third import: %d %s", w.Code, w.Body.String())
		}
	case <-time.After(2 * time.Second):
		t.Error("a third import waited instead of being refused")
	}
	for _, pw := range held {
		_ = pw.CloseWithError(errors.New("gone"))
	}
	for range maxImports {
		<-done
	}
	// The slots are free again.
	if w := do(t, s, req{method: http.MethodPost, path: "/api/import", body: `{"schemaVersion":99}`}); w.Code != http.StatusBadRequest {
		t.Errorf("after: %d %s", w.Code, w.Body.String())
	}
}

// A service worker left on this origin by another program (one that served
// a page on this port while BurrowScope wasn't running) is replaced by one
// that removes itself: whatever path its script had, the browser's update
// check (Service-Worker: script) gets 200 with that script, not a 404,
// which would leave the worker in place. Nothing else changes: the same
// constant script for every path, no token needed or given, and requests
// without the header get what they always got.
func TestStaleServiceWorkersAreRemoved(t *testing.T) {
	s := newTestServer(t)
	for _, path := range []string{"/sw.js", "/a/b/worker.js?v=2", "/", "/api/state", "/api/session", "/ext/x.js"} {
		w := do(t, s, req{path: path, noAuth: true, headers: map[string]string{"Service-Worker": "script"}})
		h := w.Header()
		if w.Code != http.StatusOK || h.Get("Content-Type") != "text/javascript; charset=utf-8" ||
			h.Get("Service-Worker-Allowed") != "/" || h.Get("Clear-Site-Data") != `"cache"` {
			t.Errorf("%s: %d %v", path, w.Code, h)
		}
		if w.Body.String() != staleWorker || strings.Contains(w.Body.String(), testToken) {
			t.Errorf("%s: body %q", path, w.Body.String())
		}
		if h.Get("Content-Security-Policy") == "" || h.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: security headers missing: %v", path, h)
		}
	}
	for _, want := range []string{"skipWaiting()", "registration.unregister()", "client.navigate(client.url)"} {
		if !strings.Contains(staleWorker, want) {
			t.Errorf("the worker lacks %q", want)
		}
	}

	// Without the header, or not a GET, or for another Host: unchanged.
	if w := do(t, s, req{path: "/sw.js", noAuth: true}); w.Code != http.StatusNotFound || w.Header().Get("Clear-Site-Data") != "" {
		t.Errorf("plain /sw.js: %d %v", w.Code, w.Header())
	}
	if w := do(t, s, req{path: "/api/state", noAuth: true}); w.Code != http.StatusUnauthorized {
		t.Errorf("plain /api/state without the token: %d", w.Code)
	}
	if w := do(t, s, req{method: http.MethodPost, path: "/api/quit", noAuth: true, headers: map[string]string{"Service-Worker": "script"}}); w.Code != http.StatusUnauthorized {
		t.Errorf("POST with the header skipped the token check: %d", w.Code)
	}
	hr := httptest.NewRequest(http.MethodGet, "http://evil.example:7600/sw.js", nil)
	hr.Header.Set("Service-Worker", "script")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, hr)
	if w.Code != http.StatusMisdirectedRequest {
		t.Errorf("another Host: %d", w.Code)
	}
}
