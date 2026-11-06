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
	"context"
	"flag"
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

// Flagger is an Extension that adds command-line flags. The program calls
// Flags before parsing, so the flags show in -help.
type Flagger interface {
	Flags(fs *flag.FlagSet)
}

// Combiner is an Extension that reports on more than the loaded scan,
// e.g. several vCenters at once. The server builds the report, exports and
// shows the source from Combine's result; nil or inv itself means just the
// loaded scan. It runs, like Augment, one rebuild at a time.
type Combiner interface {
	Combine(inv *inventory.Inventory) *inventory.Inventory
}

// Rescanner is an Extension that holds its own live scans: Refresh rescans
// them too (after the loaded scan, before the report is rebuilt), while
// the server is busy.
type Rescanner interface {
	Rescan(ctx context.Context)
}

// Closer is an Extension with something to release (e.g. vCenter
// sessions) when BurrowScope shuts down.
type Closer interface {
	Close(ctx context.Context)
}

// Credentials sign in to a vCenter or ESXi host.
type Credentials struct {
	Server   string
	Username string
	Password string
	// Fingerprint pins a certificate this computer does not trust (SHA-256).
	Fingerprint string
}

// Session is a read-only vCenter session opened by Host.Connect.
type Session interface {
	// Server is the address it is connected to.
	Server() string
	// Scan collects the inventory. files, when not nil, lists datastore
	// files afterwards (it can take many minutes) and returns a copy of the
	// inventory with them, or nil if ctx was cancelled.
	Scan(ctx context.Context) (inv *inventory.Inventory, files func(context.Context, *inventory.Inventory) *inventory.Inventory, err error)
	// Logout ends the session.
	Logout(ctx context.Context) error
}

// Host is what the server offers an extension's handlers.
type Host interface {
	// Inventory is the loaded scan, or nil.
	Inventory() *inventory.Inventory
	// Load replaces the loaded scan with inv, as opening a saved scan does
	// (any live session is logged out). Check NotBusy first. It refuses a
	// scan that fails inventory.Check (version, object-count limits).
	Load(inv *inventory.Inventory) error
	// Connect signs in to a vCenter with the same checks as the connect
	// form (server address, certificate pinning).
	Connect(ctx context.Context, cred Credentials) (Session, error)
	// WriteConnectError answers a failed Connect or Scan the way the
	// connect form gets it, including an untrusted certificate to pin.
	WriteConnectError(w http.ResponseWriter, err error)
	// TryBusy marks the server busy, as a running scan does, so the scan
	// can't be replaced or closed meanwhile. It returns false if a scan is
	// already running; otherwise call release when done.
	TryBusy() (release func(), ok bool)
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
