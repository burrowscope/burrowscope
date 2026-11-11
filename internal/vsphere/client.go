// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package vsphere collects an inventory from vCenter or ESXi through the
// vSphere API. It only reads: no method here creates, changes or deletes
// anything in the environment.
package vsphere

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/vmware/govmomi"
	"github.com/vmware/govmomi/session"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/soap"
)

// Credentials identify the endpoint and account to scan with.
type Credentials struct {
	Server   string
	Username string
	Password string
	// Fingerprint pins the server's certificate by SHA-256 (see
	// ParseFingerprint). It is used only when this computer does not trust
	// the certificate, e.g. a lab with a self-signed one. Verification is
	// never switched off.
	Fingerprint string
}

// Session is a logged-in connection to one vSphere endpoint.
type Session struct {
	client   *govmomi.Client
	server   string
	username string
}

// ErrInvalidServer is returned for server strings that are not a bare host
// or host:port.
var ErrInvalidServer = errors.New("server must be a host name or IP address, optionally with :port")

const maxUsernameLen = 256

// ParseServer validates a user-entered server and returns the SDK URL.
// Only "host" or "host:port" is accepted: no scheme, path, query or
// userinfo, so the input cannot redirect the connection somewhere else.
func ParseServer(s string) (*url.URL, error) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 253+6 || strings.ContainsAny(s, "/\\?#@ \t\r\n") {
		return nil, ErrInvalidServer
	}
	u, err := url.Parse("https://" + s)
	if err != nil || u.Hostname() == "" || u.Path != "" || u.User != nil {
		return nil, ErrInvalidServer
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, ErrInvalidServer
		}
	}
	host := u.Hostname()
	if net.ParseIP(host) == nil && !validHostname(host) {
		return nil, ErrInvalidServer
	}
	u.Path = "/sdk"
	return u, nil
}

func validHostname(h string) bool {
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

// Connect logs in to the endpoint. The password is used for this login only
// and is not retained by Session.
func Connect(ctx context.Context, cred Credentials) (*Session, error) {
	u, err := ParseServer(cred.Server)
	if err != nil {
		return nil, err
	}
	if cred.Username == "" || len(cred.Username) > maxUsernameLen {
		return nil, errors.New("username is required")
	}
	pin, err := ParseFingerprint(cred.Fingerprint)
	if err != nil {
		return nil, err
	}
	// Build the client from a URL without userinfo and log in separately, so
	// the password is not kept in the long-lived client's URL.
	sc := soap.NewClient(u, false)
	sc.DefaultTransport().DialTLSContext = pinnedDialer(pin)
	// The SDK never needs a redirect; following one would send the session
	// (and the login that follows) to wherever a server pointed it.
	sc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	vc, err := vim25.NewClient(ctx, sc)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", u.Host, redactURLError(err))
	}
	c := &govmomi.Client{Client: vc, SessionManager: session.NewManager(vc)}
	if err := c.Login(ctx, url.UserPassword(cred.Username, cred.Password)); err != nil {
		c.CloseIdleConnections()
		return nil, fmt.Errorf("log in to %s as %s: %w", u.Host, cred.Username, redactURLError(err))
	}
	return &Session{client: c, server: u.Host, username: cred.Username}, nil
}

// redactURLError strips any URL (which would carry the password in
// userinfo) out of wrapped *url.Error values before they are shown or logged.
func redactURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}
	return err
}

// Server is the host:port this session is connected to.
func (s *Session) Server() string { return s.server }

// Username is the account this session logged in as.
func (s *Session) Username() string { return s.username }

// Logout ends the vSphere session.
func (s *Session) Logout(ctx context.Context) error {
	return s.client.Logout(ctx)
}
