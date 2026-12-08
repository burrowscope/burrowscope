// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/burrowscope/burrowscope/edition"
)

func TestLoginDefaults(t *testing.T) {
	l := newLogins(&edition.NetworkConfig{})
	if l.ttl != defaultSessionTTL || l.idle != defaultIdleTTL {
		t.Errorf("ttl %v idle %v, want the defaults", l.ttl, l.idle)
	}
	// Without a Stamp function every account counts as existing, with
	// no stamp to change.
	if st, ok := l.stamp("anyone"); st != "" || !ok {
		t.Errorf("stamp = %q, %v", st, ok)
	}
}

// Expired sessions are dropped from the signed-in list and make room for
// new ones.
func TestExpiredSessionsAreDropped(t *testing.T) {
	n := newNetServer(t)
	n.login(t, "alice")
	n.advance(2 * time.Hour) // past the idle time
	bob := n.login(t, "bob") // signing in clears alice's ended session
	n.login(t, "alice")
	n.advance(50 * time.Minute)
	n.call(http.MethodGet, "/api/state", "", bob)
	n.advance(20 * time.Minute) // alice is now idle too long; bob is not

	var st stateResponse
	if err := json.Unmarshal(n.call(http.MethodGet, "/api/state", "", bob).Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if strings.Join(st.Users, ",") != "bob" {
		t.Errorf("signed in: %v, want only bob", st.Users)
	}
	n.s.logins.mu.Lock()
	defer n.s.logins.mu.Unlock()
	if len(n.s.logins.sessions) != 1 {
		t.Errorf("%d sessions kept, want 1", len(n.s.logins.sessions))
	}
}

func TestSignInRefusedWhenFull(t *testing.T) {
	n := newNetServer(t)
	now := n.s.now()
	n.s.logins.mu.Lock()
	for i := range maxSessions {
		n.s.logins.sessions["tok"+strconv.Itoa(i)] = &session{user: "u" + strconv.Itoa(i), created: now, lastSeen: now}
	}
	n.s.logins.mu.Unlock()

	w := n.call(http.MethodPost, "/api/login", `{"username":"alice","password":"correct horse battery"}`, "")
	wantError(t, w, http.StatusServiceUnavailable, "too many people are signed in")
	// A refusal for room is not a failed sign-in.
	n.s.logins.mu.Lock()
	failures := len(n.s.logins.failed)
	n.s.logins.mu.Unlock()
	if failures != 0 {
		t.Errorf("%d failure keys recorded", failures)
	}
}

// Under a flood of failures from many addresses, tracking stays bounded
// and new failures are still recorded.
func TestFailureTrackingIsBounded(t *testing.T) {
	n := newNetServer(t)
	l := n.s.logins
	now := n.s.now()
	fill := func(first time.Time) {
		l.mu.Lock()
		defer l.mu.Unlock()
		clear(l.failed)
		for i := range maxTracked {
			l.failed["ip:fill"+strconv.Itoa(i)] = &failures{n: 1, first: first.Add(-time.Duration(i) * time.Millisecond)}
		}
	}
	tracked := func(key string) (int, bool) {
		l.mu.Lock()
		defer l.mu.Unlock()
		_, ok := l.failed[key]
		return len(l.failed), ok
	}
	guess := func(ip string) {
		if w := n.call(http.MethodPost, "/api/login", `{"username":"alice","password":"guess"}`, "", ip+":1"); w.Code != http.StatusUnauthorized {
			t.Fatalf("guess: %d", w.Code)
		}
	}

	// Finished entries are dropped to make room.
	fill(now.Add(-2 * failWindow))
	guess("192.0.2.77")
	if size, ok := tracked("ip:192.0.2.77"); !ok || size > maxTracked {
		t.Errorf("after finished entries: size %d, new key kept %v", size, ok)
	}

	// With every entry live, the oldest goes.
	fill(now)
	guess("192.0.2.78")
	size, ok := tracked("ip:192.0.2.78")
	if !ok || size > maxTracked {
		t.Errorf("after live entries: size %d, new key kept %v", size, ok)
	}
	if _, old := tracked("ip:fill" + strconv.Itoa(maxTracked-1)); old {
		t.Error("the oldest entry was kept")
	}
}

// An address without a port (as some listeners report) is still limited.
func TestRateLimitWithoutAPort(t *testing.T) {
	n := newNetServer(t)
	for range maxFailures {
		n.call(http.MethodPost, "/api/login", `{"username":"alice","password":"guess"}`, "", "192.0.2.99")
	}
	w := n.call(http.MethodPost, "/api/login", `{"username":"alice","password":"correct horse battery"}`, "", "192.0.2.99")
	if w.Code != http.StatusTooManyRequests {
		t.Errorf("after %d failures: %d", maxFailures, w.Code)
	}
}

func TestSignOut(t *testing.T) {
	n := newNetServer(t)
	tok := n.login(t, "alice")
	if w := n.call(http.MethodPost, "/api/logout", "", tok); w.Code != http.StatusNoContent {
		t.Fatalf("logout: %d", w.Code)
	}
	if w := n.call(http.MethodGet, "/api/state", "", tok); w.Code != http.StatusUnauthorized {
		t.Errorf("token after logout: %d", w.Code)
	}
	if w := n.call(http.MethodPost, "/api/logout", "", tok); w.Code != http.StatusUnauthorized {
		t.Errorf("logout with an ended token: %d", w.Code)
	}
}

// Local mode has no sign-in: the endpoints answer 404 even with the token.
func TestLocalModeLoginEndpoints(t *testing.T) {
	s := newTestServer(t)
	wantError(t, do(t, s, req{method: http.MethodPost, path: "/api/logout"}), http.StatusNotFound, "no such endpoint")
	// /api/login is not routed in local mode; the handler refuses too.
	w := httptest.NewRecorder()
	s.handleLogin(w, httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"username":"a","password":"b"}`)))
	wantError(t, w, http.StatusNotFound, "no such endpoint")
	if w := do(t, s, req{path: "/api/state"}); w.Code != http.StatusOK {
		t.Errorf("logout ended the private link's token: %d", w.Code)
	}
}
