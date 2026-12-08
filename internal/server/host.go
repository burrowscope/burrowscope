// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"context"
	"log/slog"
	"net/http"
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
	return h.s.decodeScan(w, r)
}

func (h host) Connect(ctx context.Context, cred edition.Credentials) (edition.Session, error) {
	// The scan may outlive the request that started it only as long as
	// the server lives.
	if err := h.s.serverAllowed(cred.Server); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(h.s.life, cancel)()
	return vsphere.Open(ctx, cred, h.s.log)
}

func (h host) WriteConnectError(w http.ResponseWriter, err error) { h.s.writeConnectError(w, err) }

func (h host) TryBusy() (func(), bool) {
	if !h.s.busy.CompareAndSwap(false, true) {
		return nil, false
	}
	var once sync.Once
	return func() { once.Do(func() { h.s.busy.Store(false) }) }, true
}
