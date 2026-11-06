// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package edition is where other BurrowScope editions plug in. The free
// edition has no extension; a paid edition is a separate program that
// passes its Extension to app.Main.
//
// An extension adds API routes, adds views to every report the server
// builds, reports its own state to the page, and ships browser modules
// that the page loads at startup. It never replaces the server's security
// checks: its routes sit behind the same token, Origin and Host guards as
// the built-in API.
package edition

import (
	"io/fs"
	"log/slog"
	"net/http"

	"github.com/burrowscope/burrowscope/inventory"
	"github.com/burrowscope/burrowscope/report"
)

// Edition describes the running program.
type Edition struct {
	// Name is shown in the app ("Free", "Pro").
	Name string
	// Ext adds the edition's features; nil for the free edition.
	Ext Extension
}

// Free is the free edition.
func Free() Edition { return Edition{Name: "Free"} }

// Extension is the set of hooks an edition implements.
type Extension interface {
	// Routes registers the extension's API handlers. Patterns must be
	// under /api/ext/, e.g. "POST /api/ext/compare".
	Routes(mux *http.ServeMux, host Host)
	// Augment adds to a report just built from inv, e.g. a comparison
	// view. It runs every time the server rebuilds the report, one call
	// at a time.
	Augment(rep *report.Report, inv *inventory.Inventory)
	// State is sent to the page as "ext" in /api/state; nil leaves it out.
	State() any
	// Reset forgets per-scan state when the scan is closed.
	Reset()
	// Assets are the extension's browser files, served at /ext/.
	Assets() fs.FS
	// Scripts are module paths under /ext/ the page imports at startup.
	Scripts() []string
}

// Host is what the server offers an extension's handlers.
type Host interface {
	// Inventory is the loaded scan, or nil.
	Inventory() *inventory.Inventory
	// Rebuild rebuilds the report (calling Augment) after the extension's
	// state changed. It returns false if no scan is loaded.
	Rebuild() bool
	// NotBusy writes 409 and returns false while a scan is running.
	NotBusy(w http.ResponseWriter) bool
	// DecodeScan reads a saved scan from the request body with the same
	// size and shape checks as opening a scan file.
	DecodeScan(w http.ResponseWriter, r *http.Request) (*inventory.Inventory, bool)
	// WriteState answers with the same body as GET /api/state.
	WriteState(w http.ResponseWriter, r *http.Request)
	// WriteJSON and WriteError write responses in the API's format.
	WriteJSON(w http.ResponseWriter, status int, v any)
	WriteError(w http.ResponseWriter, status int, msg string)
	Log() *slog.Logger
}
