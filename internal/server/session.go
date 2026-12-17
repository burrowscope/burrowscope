// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
)

// bootTTL is how long the one-time launch code stays redeemable.
const bootTTL = 2 * time.Minute

var (
	errBootInvalid = errors.New("this link is not valid: open BurrowScope with the link printed in its terminal window")
	errBootExpired = errors.New("this link has expired: open BurrowScope with the link printed in its terminal window")
	errBootReused  = errors.New("this link was already used, possibly by someone else; access has been reset: " +
		"use the new link printed in BurrowScope's terminal window")
)

// NewToken returns a random 256-bit secret, URL-safe.
func NewToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // crypto/rand.Read never fails (Go 1.24+)
	return base64.RawURLEncoding.EncodeToString(b)
}

// auth holds the API token and the one-time launch code.
//
// The browser is launched with the launch code, never the token, because
// launcher arguments are visible to other users (ps, /proc/<pid>/cmdline).
// The code is single-use and short-lived: if it is redeemed twice, someone
// raced the user for it, so the token is rotated, which revokes whoever won.
// That happens once: later redemptions are refused without rotating again,
// so replaying the code can't keep revoking the user or flood them with
// notices.
type auth struct {
	mu        sync.Mutex
	token     string
	boot      string
	bootUntil time.Time
	bootUsed  bool
	bootLate  bool // OnBootExpired already called
	rotated   bool // a reuse already rotated the token
	onRotate  func(token string)
	onLate    func()
}

func newAuth(token string, now time.Time, onRotate func(string), onLate func()) *auth {
	if token == "" {
		token = NewToken()
	}
	return &auth{token: token, boot: NewToken(), bootUntil: now.Add(bootTTL), onRotate: onRotate, onLate: onLate}
}

func (a *auth) valid(got string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return subtle.ConstantTimeCompare([]byte(got), []byte(a.token)) == 1
}

func (a *auth) redeem(code string, now time.Time) (string, error) {
	a.mu.Lock()
	if subtle.ConstantTimeCompare([]byte(code), []byte(a.boot)) != 1 {
		a.mu.Unlock()
		return "", errBootInvalid
	}
	// Expiry first: after the TTL a leaked code (e.g. from a browser's
	// command line) is just dead, and must not let anyone revoke the
	// session over and over.
	if now.After(a.bootUntil) {
		// Never used: the browser was just slow. Report it once.
		late := !a.bootUsed && !a.bootLate && a.onLate != nil
		a.bootLate = a.bootLate || late
		notify := a.onLate
		a.mu.Unlock()
		if late {
			notify()
		}
		return "", errBootExpired
	}
	if a.bootUsed && a.rotated {
		a.mu.Unlock()
		return "", errBootReused
	}
	if a.bootUsed {
		a.rotated = true
		a.token = NewToken()
		token, notify := a.token, a.onRotate
		a.mu.Unlock()
		if notify != nil {
			notify(token)
		}
		return "", errBootReused
	}
	a.bootUsed = true
	token := a.token
	a.mu.Unlock()
	return token, nil
}

// Token is the current API token, for the link printed in the terminal.
func (s *Server) Token() string {
	s.auth.mu.Lock()
	defer s.auth.mu.Unlock()
	return s.auth.token
}

// BootCode is the one-time code for the browser launch link.
func (s *Server) BootCode() string {
	s.auth.mu.Lock()
	defer s.auth.mu.Unlock()
	return s.auth.boot
}

func (s *Server) validToken(r *http.Request) bool {
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return ok && s.auth.valid(got)
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	// Like a sign-in, this comes before the token check and is tiny: don't
	// let a slow sender hold the connection.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(loginTimeout))
	var req struct {
		Boot string `json:"boot"`
	}
	if !decodeJSON(w, r, 1<<10, &req) {
		return
	}
	token, err := s.auth.redeem(req.Boot, s.now())
	if err != nil {
		if errors.Is(err, errBootReused) {
			s.log.Error("the launch link was redeemed twice; the session token was rotated. If you did not open BurrowScope twice, another user on this machine may have tried to take over the session")
		}
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": token})
}
