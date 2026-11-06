// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"

	"github.com/burrowscope/burrowscope/edition"
	"github.com/burrowscope/burrowscope/internal/vsphere"
	"github.com/burrowscope/burrowscope/inventory"
)

// host is the server as an edition extension sees it (edition.Host).
type host struct{ s *Server }

func (h host) Inventory() *inventory.Inventory {
	inv, _ := h.s.current()
	return inv
}

func (h host) Load(inv *inventory.Inventory) error {
	if err := inv.Check(); err != nil {
		return err
	}
	h.s.load(inv, nil)
	return nil
}
func (h host) Rebuild() bool                                      { return h.s.rebuild() }
func (h host) NotBusy(w http.ResponseWriter) bool                 { return h.s.notBusy(w) }
func (h host) WriteState(w http.ResponseWriter, r *http.Request)  { h.s.handleState(w, r) }
func (h host) WriteJSON(w http.ResponseWriter, status int, v any) { writeJSON(w, status, v) }
func (h host) WriteError(w http.ResponseWriter, status int, msg string) {
	writeError(w, status, msg)
}
func (h host) Log() *slog.Logger { return h.s.log }

func (h host) DecodeScan(w http.ResponseWriter, r *http.Request) (*inventory.Inventory, bool) {
	return decodeScan(w, r)
}

func (h host) Connect(ctx context.Context, cred edition.Credentials) (edition.Session, error) {
	if _, err := vsphere.ParseServer(cred.Server); err != nil {
		return nil, inputError{err}
	}
	if strings.TrimSpace(cred.Username) == "" {
		return nil, inputError{errors.New("username is required")}
	}
	if _, err := vsphere.ParseFingerprint(cred.Fingerprint); err != nil {
		return nil, inputError{err}
	}
	// The scan may outlive the request that started it only as long as
	// the server lives.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(h.s.life, cancel)()
	sess, err := vsphere.Connect(ctx, vsphere.Credentials{
		Server: cred.Server, Username: strings.TrimSpace(cred.Username), Password: cred.Password, Fingerprint: cred.Fingerprint,
	})
	if err != nil {
		return nil, err
	}
	return session{sess: sess, log: h.s.log}, nil
}

func (h host) WriteConnectError(w http.ResponseWriter, err error) { writeConnectError(w, err) }

func (h host) TryBusy() (func(), bool) {
	if !h.s.busy.CompareAndSwap(false, true) {
		return nil, false
	}
	var once sync.Once
	return func() { once.Do(func() { h.s.busy.Store(false) }) }, true
}

// session is a vsphere.Session as an edition.Session.
type session struct {
	sess *vsphere.Session
	log  *slog.Logger
}

func (s session) Server() string { return s.sess.Server() }

func (s session) Logout(ctx context.Context) error { return s.sess.Logout(ctx) }

func (s session) Scan(ctx context.Context) (*inventory.Inventory, func(context.Context, *inventory.Inventory) *inventory.Inventory, error) {
	inv, files, err := s.sess.Collect(ctx, s.log)
	if err != nil {
		return nil, nil, err
	}
	if files == nil {
		return inv, nil, nil
	}
	return inv, files.Run, nil
}

// inputError is a request the user can fix (400), not a failure to reach
// the vCenter (502).
type inputError struct{ error }

func (e inputError) Unwrap() error { return e.error }
