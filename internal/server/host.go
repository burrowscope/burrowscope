// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"log/slog"
	"net/http"

	"github.com/burrowscope/burrowscope/inventory"
)

// host is the server as an edition extension sees it (edition.Host).
type host struct{ s *Server }

func (h host) Inventory() *inventory.Inventory {
	inv, _, _ := h.s.current()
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
