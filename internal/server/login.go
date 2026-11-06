// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"context"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/burrowscope/burrowscope/edition"
)

// Network mode (an edition's network service): people sign in with a
// username and password and get a session token, used exactly like the
// private link's token (Authorization: Bearer, kept in sessionStorage). The
// private link and the launch code don't exist in this mode.

const (
	defaultSessionTTL  = 12 * time.Hour
	defaultIdleTTL     = time.Hour
	maxSessions        = 1000
	maxSessionsPerUser = 20 // the oldest is ended to make room
	maxLoginBody       = 4 << 10
	loginTimeout       = 10 * time.Second
	maxUsernameLen     = 64

	// Failed sign-ins are limited per address (an IPv6 /64 counts as one),
	// per name and address, and per name from anywhere. Past a limit within
	// failWindow, that key is refused for failWindow. The per-name limit is
	// higher, so someone who knows a name can't easily lock its owner out.
	maxFailures       = 5
	maxNameFailures   = 50
	failWindow        = 15 * time.Minute
	maxTracked        = 10_000 // keys tracked for failures
	errBusySignInText = "The server is busy signing people in. Try again in a moment."
)

type session struct {
	user     string
	stamp    string // the account's stamp at sign-in (NetworkConfig.Stamp)
	created  time.Time
	lastSeen time.Time
}

type failures struct {
	n     int
	first time.Time
	until time.Time // refused until then
}

// logins holds the sessions and failed sign-ins of network mode.
type logins struct {
	cfg  *edition.NetworkConfig
	ttl  time.Duration
	idle time.Duration

	mu       sync.Mutex
	sessions map[string]*session // by token
	failed   map[string]*failures
}

func newLogins(cfg *edition.NetworkConfig) *logins {
	l := &logins{cfg: cfg, ttl: cfg.SessionTTL, idle: cfg.IdleTTL, sessions: map[string]*session{}, failed: map[string]*failures{}}
	if l.ttl <= 0 {
		l.ttl = defaultSessionTTL
	}
	if l.idle <= 0 {
		l.idle = defaultIdleTTL
	}
	return l
}

// stamp is the account's current stamp, and whether it exists.
func (l *logins) stamp(user string) (string, bool) {
	if l.cfg.Stamp == nil {
		return "", true
	}
	return l.cfg.Stamp(user)
}

func (l *logins) expired(s *session, now time.Time) bool {
	return now.Sub(s.created) > l.ttl || now.Sub(s.lastSeen) > l.idle
}

// user returns the signed-in user of token, and refreshes its idle time.
func (l *logins) user(token string, now time.Time) (string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var found *session
	for t, s := range l.sessions {
		// Compare every token in constant time, so timing reveals nothing.
		if subtle.ConstantTimeCompare([]byte(t), []byte(token)) == 1 {
			found = s
		}
	}
	if found == nil {
		return "", false
	}
	if st, ok := l.stamp(found.user); l.expired(found, now) || !ok || st != found.stamp {
		delete(l.sessions, token)
		return "", false
	}
	found.lastSeen = now
	return found.user, true
}

// users lists who is signed in now, each name once, sorted.
func (l *logins) users(now time.Time) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for t, s := range l.sessions {
		if l.expired(s, now) {
			delete(l.sessions, t)
			continue
		}
		if !slices.Contains(out, s.user) {
			out = append(out, s.user)
		}
	}
	slices.Sort(out)
	return out
}

// add starts a session, making room if need be; false when it can't.
func (l *logins) add(token string, s *session, now time.Time) bool {
	var oldest string
	mine := 0
	for t, ss := range l.sessions {
		if l.expired(ss, now) {
			delete(l.sessions, t)
			continue
		}
		if ss.user == s.user {
			mine++
			if oldest == "" || ss.created.Before(l.sessions[oldest].created) {
				oldest = t
			}
		}
	}
	if mine >= maxSessionsPerUser {
		delete(l.sessions, oldest)
	}
	if len(l.sessions) >= maxSessions {
		return false
	}
	l.sessions[token] = s
	return true
}

// blocked reports whether sign-ins for key are refused now, and until when.
func (l *logins) blocked(key string, now time.Time) (time.Time, bool) {
	f := l.failed[key]
	if f == nil {
		return time.Time{}, false
	}
	if now.Before(f.until) {
		return f.until, true
	}
	if now.Sub(f.first) > failWindow {
		delete(l.failed, key)
	}
	return time.Time{}, false
}

// fail counts an attempt against key, blocking it from limit on.
func (l *logins) fail(key string, limit int, now time.Time) {
	f := l.failed[key]
	if f == nil || now.Sub(f.first) > failWindow {
		if f == nil && len(l.failed) >= maxTracked {
			l.makeRoom(now)
		}
		f = &failures{first: now}
		l.failed[key] = f
	}
	f.n++
	if f.n >= limit {
		f.until = now.Add(failWindow)
	}
}

// unfail takes back an attempt counted by fail that turned out not to be
// a failure (a sign-in that worked, or never got checked).
func (l *logins) unfail(key string, limit int) {
	if f := l.failed[key]; f != nil {
		if f.n--; f.n < limit {
			f.until = time.Time{}
		}
		if f.n <= 0 {
			delete(l.failed, key)
		}
	}
}

// makeRoom drops finished entries, or else the oldest one, so failures
// are always recorded, even in a flood.
func (l *logins) makeRoom(now time.Time) {
	var oldest string
	for k, f := range l.failed {
		if now.After(f.until) && now.Sub(f.first) > failWindow {
			delete(l.failed, k)
		} else if oldest == "" || f.first.Before(l.failed[oldest].first) {
			oldest = k
		}
	}
	if len(l.failed) >= maxTracked {
		delete(l.failed, oldest)
	}
}

// remoteIP is the connection's address. Network mode doesn't trust proxy
// headers: they are easy to forge.
func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// addressKey is what failures are counted by: the IPv4 address, or the
// IPv6 /64, since one client easily has a whole /64.
func addressKey(ip string) string {
	if a := net.ParseIP(ip); a != nil && a.To4() == nil {
		return "ip:" + a.Mask(net.CIDRMask(64, 128)).String() + "/64"
	}
	return "ip:" + ip
}

// validUsername allows printable ASCII only: no case-folding tricks, and
// no control characters in the log.
func validUsername(s string) bool {
	if s == "" || len(s) > maxUsernameLen {
		return false
	}
	for i := range len(s) {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

func (s *Server) handleAuthInfo(w http.ResponseWriter, _ *http.Request) {
	mode := "link"
	if s.logins != nil {
		mode = "login"
	}
	// The edition's name is no secret; the sign-in screen shows it.
	writeJSON(w, http.StatusOK, map[string]string{"mode": mode, "edition": s.edition.Name})
}

// handleLogin signs a user in and returns a session token.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if s.logins == nil {
		writeError(w, http.StatusNotFound, "no such endpoint")
		return
	}
	// A sign-in is small: don't let a slow sender hold the connection.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(loginTimeout))
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, maxLoginBody, &req) {
		return
	}
	user := strings.TrimSpace(req.Username)
	if !validUsername(user) || req.Password == "" || len(req.Password) > 1024 {
		writeError(w, http.StatusBadRequest, "enter your username and password")
		return
	}
	l, now, ip := s.logins, s.now(), remoteIP(r)
	name := strings.ToLower(user)
	keys := []struct {
		key   string
		limit int
	}{{addressKey(ip), maxFailures}, {"user:" + name + "|" + addressKey(ip), maxFailures}, {"user:" + name, maxNameFailures}}

	// Count the attempt before checking the password, and take it back
	// afterwards if it wasn't a failure, so a burst of parallel attempts
	// can't all slip past the limit.
	l.mu.Lock()
	var until time.Time
	for _, k := range keys {
		if u, b := l.blocked(k.key, now); b && u.After(until) {
			until = u
		}
	}
	if until.IsZero() {
		for _, k := range keys {
			l.fail(k.key, k.limit, now)
		}
	}
	l.mu.Unlock()
	// The name is logged only for a real account: people sometimes type
	// their password into the name field.
	logName := "(unknown account)"
	if _, ok := l.stamp(name); ok {
		logName = name
	}
	if !until.IsZero() {
		s.log.Warn("sign-in refused: too many failures", "user", logName, "from", ip)
		w.Header().Set("Retry-After", strconv.Itoa(int(until.Sub(now).Seconds())+1))
		writeError(w, http.StatusTooManyRequests, "Too many failed sign-ins. Try again in "+strconv.Itoa(int(until.Sub(now).Minutes())+1)+" minutes.")
		return
	}
	takeBack := func() {
		l.mu.Lock()
		for _, k := range keys {
			l.unfail(k.key, k.limit)
		}
		l.mu.Unlock()
	}

	// The stamp is taken before the check, so a password changed during it
	// leaves this session with the old stamp, and it ends.
	stamp, _ := l.stamp(name)
	ctx, cancel := context.WithTimeout(r.Context(), loginTimeout)
	defer cancel()
	err := l.cfg.Authenticate(ctx, name, req.Password)
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		takeBack() // never checked: not a failure
		writeError(w, http.StatusServiceUnavailable, errBusySignInText)
		return
	}
	if err != nil {
		s.log.Warn("sign-in failed", "user", logName, "from", ip)
		writeError(w, http.StatusUnauthorized, "Wrong username or password.")
		return
	}
	takeBack()

	token := NewToken()
	l.mu.Lock()
	ok := l.add(token, &session{user: name, stamp: stamp, created: now, lastSeen: now}, now)
	l.mu.Unlock()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "too many people are signed in; try again later")
		return
	}
	s.log.Info("signed in", "user", name, "from", ip)
	writeJSON(w, http.StatusOK, map[string]string{"token": token, "user": name})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if s.logins == nil {
		writeError(w, http.StatusNotFound, "no such endpoint")
		return
	}
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	s.logins.mu.Lock()
	user := ""
	if ss := s.logins.sessions[token]; ss != nil {
		user = ss.user
	}
	delete(s.logins.sessions, token)
	s.logins.mu.Unlock()
	s.log.Info("signed out", "user", user, "from", remoteIP(r))
	w.WriteHeader(http.StatusNoContent)
}

type userKey struct{}

// signedIn is the user a request was made by (network mode), or "".
func signedIn(r *http.Request) string {
	u, _ := r.Context().Value(userKey{}).(string)
	return u
}
