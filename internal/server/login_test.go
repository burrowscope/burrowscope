// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/burrowscope/burrowscope/edition"
)

const netHost = "bs.example.com:8443"

type netServer struct {
	s      *Server
	mu     sync.Mutex
	clock  time.Time
	gone   map[string]bool   // accounts removed since sign-in
	stamps map[string]string // account stamps; changed by a password change
	gate   chan struct{}     // when set, the "wait" password blocks on it
	calls  atomic.Int32      // Authenticate calls
}

func newNetServer(t *testing.T, opts ...func(*Config)) *netServer {
	t.Helper()
	n := &netServer{clock: time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)}
	cfg := Config{
		Static: fstest.MapFS{"index.html": {Data: []byte("<!doctype html><title>t</title>")}},
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:    func() time.Time { n.mu.Lock(); defer n.mu.Unlock(); return n.clock },
		Network: &edition.NetworkConfig{
			URL: "https://" + netHost + "/", Hosts: []string{netHost},
			Authenticate: func(ctx context.Context, user, pass string) error {
				n.calls.Add(1)
				switch pass {
				case "busy":
					return context.DeadlineExceeded
				case "wait":
					<-n.gate
				}
				if (user == "alice" || user == "bob") && pass == "correct horse battery" {
					return nil
				}
				return errors.New("no")
			},
			Stamp: func(user string) (string, bool) {
				n.mu.Lock()
				defer n.mu.Unlock()
				return n.stamps[user], (user == "alice" || user == "bob") && !n.gone[user]
			},
			IdleTTL: time.Hour, SessionTTL: 12 * time.Hour,
		},
	}
	for _, o := range opts {
		o(&cfg)
	}
	n.s = New(cfg)
	return n
}

func (n *netServer) advance(d time.Duration) {
	n.mu.Lock()
	n.clock = n.clock.Add(d)
	n.mu.Unlock()
}

// call makes a request as a browser on the service's own origin would.
func (n *netServer) call(method, path, body, token string, from ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://"+netHost+path, strings.NewReader(body))
	r.Host = netHost
	r.RemoteAddr = "192.0.2.10:50000"
	if len(from) > 0 {
		r.RemoteAddr = from[0]
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	n.s.Handler().ServeHTTP(w, r)
	return w
}

func (n *netServer) login(t *testing.T, user string) string {
	t.Helper()
	w := n.call(http.MethodPost, "/api/login", `{"username":"`+user+`","password":"correct horse battery"}`, "")
	var out struct{ Token, User string }
	if err := json.Unmarshal(w.Body.Bytes(), &out); w.Code != http.StatusOK || err != nil || out.Token == "" || out.User != user {
		t.Fatalf("login %s: %d %s", user, w.Code, w.Body.String())
	}
	return out.Token
}

func TestNetworkModeSignIn(t *testing.T) {
	n := newNetServer(t)
	if w := n.call(http.MethodGet, "/api/auth", "", ""); !strings.Contains(w.Body.String(), `"mode":"login"`) {
		t.Errorf("auth mode: %s", w.Body.String())
	}
	// There is no private link or launch code in network mode.
	if w := n.call(http.MethodPost, "/api/session", `{"boot":"x"}`, ""); w.Code == http.StatusOK {
		t.Error("the launch-code route answers in network mode")
	}
	if w := n.call(http.MethodGet, "/api/state", "", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("state without signing in: %d", w.Code)
	}
	if w := n.call(http.MethodPost, "/api/login", `{"username":"alice","password":"wrong"}`, ""); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "Wrong username or password") {
		t.Errorf("wrong password: %d %s", w.Code, w.Body.String())
	}
	if w := n.call(http.MethodPost, "/api/login", `{"username":"","password":""}`, ""); w.Code != http.StatusBadRequest {
		t.Errorf("empty: %d", w.Code)
	}

	alice := n.login(t, "alice")
	bob := n.login(t, "bob")
	w := n.call(http.MethodGet, "/api/state", "", alice)
	var st stateResponse
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil || !st.Network || st.User != "alice" || strings.Join(st.Users, ",") != "alice,bob" {
		t.Fatalf("state: %s", w.Body.String())
	}
	if h := w.Header().Get("Strict-Transport-Security"); !strings.Contains(h, "max-age=") {
		t.Errorf("no HSTS: %q", h)
	}
	// Everyone shares the workspace: bob sees what alice loads.
	n.call(http.MethodPost, "/api/demo", "", alice)
	if w := n.call(http.MethodGet, "/api/state", "", bob); !strings.Contains(w.Body.String(), `"loaded":true`) {
		t.Error("the workspace is not shared")
	}
	// Quit is refused: stopping a service is done on the server.
	if w := n.call(http.MethodPost, "/api/quit", "", alice); w.Code != http.StatusForbidden {
		t.Errorf("quit: %d", w.Code)
	}
	// Signing out ends that session only.
	if w := n.call(http.MethodPost, "/api/logout", "", bob); w.Code != http.StatusNoContent {
		t.Errorf("logout: %d", w.Code)
	}
	if w := n.call(http.MethodGet, "/api/state", "", bob); w.Code != http.StatusUnauthorized {
		t.Errorf("after logout: %d", w.Code)
	}
	if w := n.call(http.MethodGet, "/api/state", "", alice); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "bob") {
		t.Errorf("alice after bob left: %d %s", w.Code, w.Body.String())
	}
}

func TestNetworkModeSessionsEnd(t *testing.T) {
	n := newNetServer(t)
	tok := n.login(t, "alice")
	n.advance(50 * time.Minute)
	if w := n.call(http.MethodGet, "/api/state", "", tok); w.Code != http.StatusOK {
		t.Fatalf("within the idle time: %d", w.Code)
	}
	n.advance(61 * time.Minute) // idle for over an hour
	if w := n.call(http.MethodGet, "/api/state", "", tok); w.Code != http.StatusUnauthorized {
		t.Errorf("after an idle hour: %d", w.Code)
	}
	// However active, a session ends after its lifetime.
	tok = n.login(t, "alice")
	for range 14 {
		n.advance(55 * time.Minute)
		n.call(http.MethodGet, "/api/state", "", tok)
	}
	if w := n.call(http.MethodGet, "/api/state", "", tok); w.Code != http.StatusUnauthorized {
		t.Errorf("after 12 hours: %d", w.Code)
	}
}

func TestNetworkModeRemovedAccountSignedOut(t *testing.T) {
	n := newNetServer(t)
	alice, bob := n.login(t, "alice"), n.login(t, "bob")
	n.mu.Lock()
	n.gone = map[string]bool{"alice": true}
	n.mu.Unlock()
	if w := n.call(http.MethodGet, "/api/state", "", alice); w.Code != http.StatusUnauthorized {
		t.Errorf("removed account: %d", w.Code)
	}
	if w := n.call(http.MethodGet, "/api/state", "", bob); w.Code != http.StatusOK {
		t.Errorf("other account: %d", w.Code)
	}
}

func TestNetworkModeRateLimitsFailures(t *testing.T) {
	n := newNetServer(t)
	const right, wrong = `"password":"correct horse battery"}`, `"password":"guess"}`
	for range maxFailures {
		n.call(http.MethodPost, "/api/login", `{"username":"alice",`+wrong, "")
	}
	// That address is refused, even with the right password, for any name...
	for _, name := range []string{"alice", "bob"} {
		w := n.call(http.MethodPost, "/api/login", `{"username":"`+name+`",`+right, "")
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
			t.Errorf("%s from the blocked address: %d %v", name, w.Code, w.Header())
		}
	}
	// ...but a stranger's guesses don't lock alice out from elsewhere.
	if w := n.call(http.MethodPost, "/api/login", `{"username":"alice",`+right, "", "203.0.113.9:1"); w.Code != http.StatusOK {
		t.Errorf("alice from elsewhere: %d", w.Code)
	}
	// Many guesses at one name from many addresses do block that name.
	for i := range maxNameFailures {
		n.call(http.MethodPost, "/api/login", `{"username":"bob",`+wrong, "", "198.51.100."+strconv.Itoa(i)+":1")
	}
	if w := n.call(http.MethodPost, "/api/login", `{"username":"bob",`+right, "", "192.0.2.1:1"); w.Code != http.StatusTooManyRequests {
		t.Errorf("bob after a spread-out attack: %d", w.Code)
	}
	// One IPv6 /64 is one address.
	for i := range maxFailures {
		n.call(http.MethodPost, "/api/login", `{"username":"alice",`+wrong, "", "[2001:db8:1:2::"+strconv.Itoa(i+1)+"]:1")
	}
	if w := n.call(http.MethodPost, "/api/login", `{"username":"alice",`+right, "", "[2001:db8:1:2::ffff]:1"); w.Code != http.StatusTooManyRequests {
		t.Errorf("another address in the same /64: %d", w.Code)
	}
	n.advance(failWindow + time.Minute)
	n.login(t, "alice")
}

func TestNetworkModeParallelGuessesAreCounted(t *testing.T) {
	n := newNetServer(t)
	n.gate = make(chan struct{})
	const tries = 20
	var refused atomic.Int32
	var wg sync.WaitGroup
	for range tries {
		wg.Go(func() {
			if w := n.call(http.MethodPost, "/api/login", `{"username":"alice","password":"wait"}`, ""); w.Code == http.StatusTooManyRequests {
				refused.Add(1)
			}
		})
	}
	for refused.Load() < tries-maxFailures {
		time.Sleep(time.Millisecond)
	}
	close(n.gate)
	wg.Wait()
	if got := n.calls.Load(); got != maxFailures {
		t.Errorf("%d passwords checked in a burst, want %d", got, maxFailures)
	}
}

func TestNetworkModeBusyIsNotAFailure(t *testing.T) {
	n := newNetServer(t)
	for range maxFailures + 2 {
		if w := n.call(http.MethodPost, "/api/login", `{"username":"alice","password":"busy"}`, ""); w.Code != http.StatusServiceUnavailable {
			t.Fatalf("busy: %d", w.Code)
		}
	}
	n.login(t, "alice")
}

func TestNetworkModePasswordChangeSignsOut(t *testing.T) {
	n := newNetServer(t)
	n.stamps = map[string]string{"alice": "v1"}
	tok := n.login(t, "alice")
	n.mu.Lock()
	n.stamps["alice"] = "v2"
	n.mu.Unlock()
	if w := n.call(http.MethodGet, "/api/state", "", tok); w.Code != http.StatusUnauthorized {
		t.Errorf("after a password change: %d", w.Code)
	}
	if w := n.call(http.MethodGet, "/api/state", "", n.login(t, "alice")); w.Code != http.StatusOK {
		t.Errorf("signed in again: %d", w.Code)
	}
}

func TestNetworkModeSessionsPerUser(t *testing.T) {
	n := newNetServer(t)
	first := n.login(t, "alice")
	for range maxSessionsPerUser {
		n.advance(time.Second)
		n.login(t, "alice")
	}
	if w := n.call(http.MethodGet, "/api/state", "", first); w.Code != http.StatusUnauthorized {
		t.Errorf("the oldest session should have ended: %d", w.Code)
	}
}

func TestNetworkModeNoHSTSWhenSelfSigned(t *testing.T) {
	n := newNetServer(t)
	n.s.logins.cfg.SelfSigned = true
	if w := n.call(http.MethodPost, "/api/auth", "", ""); w.Header().Get("Strict-Transport-Security") != "" {
		t.Error("HSTS with a self-signed certificate")
	}
}

func TestNetworkModeOddNames(t *testing.T) {
	n := newNetServer(t)
	for _, name := range []string{"\u212Alice", "al ice", "a\u0000"} {
		if w := n.call(http.MethodPost, "/api/login", `{"username":"`+name+`","password":"correct horse battery"}`, ""); w.Code != http.StatusBadRequest {
			t.Errorf("%q: %d", name, w.Code)
		}
	}
	// Names are matched without case, and shown as the account's.
	w := n.call(http.MethodPost, "/api/login", `{"username":"ALICE","password":"correct horse battery"}`, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"user":"alice"`) {
		t.Errorf("ALICE: %d %s", w.Code, w.Body.String())
	}
}

func TestNetworkModeHostAndOrigin(t *testing.T) {
	n := newNetServer(t)
	r := httptest.NewRequest(http.MethodGet, "https://127.0.0.1:8443/", nil)
	r.Host = "127.0.0.1:8443"
	w := httptest.NewRecorder()
	n.s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusMisdirectedRequest {
		t.Errorf("unlisted host: %d", w.Code)
	}
	tok := n.login(t, "alice")
	for origin, want := range map[string]int{"https://" + netHost: http.StatusOK, "http://" + netHost: http.StatusForbidden, "https://evil.example": http.StatusForbidden} {
		r := httptest.NewRequest(http.MethodGet, "https://"+netHost+"/api/state", nil)
		r.Host = netHost
		r.Header.Set("Origin", origin)
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		n.s.Handler().ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("origin %s: %d, want %d", origin, w.Code, want)
		}
	}
	// Sign-in takes JSON only: a cross-site form can't post it.
	r = httptest.NewRequest(http.MethodPost, "https://"+netHost+"/api/login", strings.NewReader("username=alice&password=x"))
	r.Host = netHost
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	n.s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("form post: %d", w.Code)
	}
}

func TestLocalModeHasNoLogin(t *testing.T) {
	s := newTestServer(t)
	if w := do(t, s, req{path: "/api/auth", noAuth: true}); !strings.Contains(w.Body.String(), `"mode":"link"`) {
		t.Errorf("auth mode: %s", w.Body.String())
	}
	if w := do(t, s, req{method: http.MethodPost, path: "/api/login", body: `{"username":"a","password":"b"}`, noAuth: true}); w.Code == http.StatusOK {
		t.Error("login answered in local mode")
	}
	if w := do(t, s, req{path: "/"}); w.Header().Get("Strict-Transport-Security") != "" {
		t.Error("HSTS on plain http")
	}
}

// The edition's Guard sees only signed-in API requests: signing in, the
// sign-in mode and the static files stay outside it.
func TestNetworkGuard(t *testing.T) {
	var refuse atomic.Bool
	n := newNetServer(t, func(c *Config) {
		c.Network.Guard = func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if refuse.Load() {
					writeError(w, http.StatusForbidden, "refused by the edition")
					return
				}
				next.ServeHTTP(w, r)
			})
		}
	})
	refuse.Store(true)
	if w := n.call(http.MethodGet, "/", "", ""); w.Code != http.StatusOK {
		t.Errorf("static page: %d", w.Code)
	}
	if w := n.call(http.MethodGet, "/api/auth", "", ""); w.Code != http.StatusOK {
		t.Errorf("auth mode: %d", w.Code)
	}
	if w := n.call(http.MethodGet, "/api/state", "", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("state without signing in: %d, want 401 (the token is checked first)", w.Code)
	}
	alice := n.login(t, "alice")
	if w := n.call(http.MethodGet, "/api/state", "", alice); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "refused by the edition") {
		t.Errorf("state while refused: %d %s", w.Code, w.Body.String())
	}
	refuse.Store(false)
	if w := n.call(http.MethodGet, "/api/state", "", alice); w.Code != http.StatusOK {
		t.Errorf("state once allowed: %d %s", w.Code, w.Body.String())
	}
}
