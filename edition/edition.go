// SPDX-FileCopyrightText: 2026 HNY Labs LLC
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
	"errors"
	"flag"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/burrowscope/burrowscope/inventory"
	"github.com/burrowscope/burrowscope/report"
)

// Edition describes the running program.
type Edition struct {
	// Name is shown in the app ("Free", "Pro").
	Name string
	// Ext adds the edition's features; nil for the free edition.
	Ext Extension
	// Downloads is where the edition's releases are published (its
	// <name>/latest/VERSION is what the opt-in update check reads). Empty:
	// the free edition's, https://downloads.burrowscope.com/.
	Downloads string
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

// ReportCombiner is a Combiner that also makes the report of the scan its
// Combine returned (e.g. from each vCenter's own report, with
// report.BuildOverview for the whole and report.Lead for the vCenter
// column), so the server doesn't build a report of the combined scan only
// for Augment to replace it. CombinedReport gets the scan Combine returned
// (never the loaded scan itself) and the time ages are counted from; nil
// has the server build the report as usual. Augment still runs after it.
// Like Combine it runs one rebuild at a time.
type ReportCombiner interface {
	Combiner
	CombinedReport(inv *inventory.Inventory, asOf time.Time) *report.Report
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

// Commander is an Extension with command-line commands of its own:
// "burrowscope <name> ..." runs Command.Run instead of the app.
type Commander interface {
	Commands() []Command
}

// Command is one command-line command.
type Command struct {
	Name    string
	Summary string // one line for the usage message
	// Run runs the command with its own arguments and returns the exit
	// code. ctx is cancelled on Ctrl+C.
	Run func(ctx context.Context, tools Tools, args []string, stdout, stderr io.Writer) int
}

// Tools are what the program offers a command (there is no server).
type Tools struct {
	// Connect signs in to a vCenter with the same checks as the connect
	// form (server address, certificate verification and pinning).
	Connect func(ctx context.Context, cred Credentials) (Session, error)
	// Log is the program's logger (stderr).
	Log *slog.Logger
}

// KeepAliver is an Extension that may need BurrowScope to keep running
// with no page open (e.g. scheduled scans). Without a terminal, the app
// otherwise quits a few minutes after its last page closes.
type KeepAliver interface {
	KeepRunning() bool
}

// InputError is a request the user can fix (e.g. a malformed server
// address), as opposed to a failure to reach the vCenter.
type InputError struct{ Err error }

func (e InputError) Error() string { return e.Err.Error() }
func (e InputError) Unwrap() error { return e.Err }

// Certificate is a vCenter certificate this computer does not trust,
// carried by the error Connect returns (see UntrustedCertificate), so the
// user can check its fingerprint and pin it. Its text fields come from the
// server and are untrusted.
type Certificate struct {
	Host        string
	Fingerprint string // SHA-256, "AB:CD:…"
	Subject     string
	Issuer      string
	NotAfter    time.Time
	// Changed is set when a different certificate was pinned.
	Changed bool
}

// ErrServerNotAllowed is matched (errors.Is) by a Connect error for a
// server that network mode's allowlist (NetworkConfig.Servers) doesn't
// have. Its text names the servers that are allowed.
var ErrServerNotAllowed = errors.New("server not allowed")

// ErrSessionExpired is matched (errors.Is) by a Scan error when vCenter no
// longer knows the session: it ended it (idle timeout, an administrator),
// so scanning again needs a new Connect with the password. BurrowScope
// keeps sessions alive while they are open, so this is rare.
var ErrSessionExpired = errors.New("the vCenter session has expired")

// UntrustedCertificate returns the certificate a Connect error is about,
// if the error is that the certificate is not trusted.
func UntrustedCertificate(err error) (Certificate, bool) {
	var c interface{ Certificate() Certificate }
	if errors.As(err, &c) {
		return c.Certificate(), true
	}
	return Certificate{}, false
}

// Network is an Extension that can run BurrowScope as a network service:
// an HTTPS listener and a login instead of the loopback listener and the
// private link. The program asks after parsing its flags.
type Network interface {
	// NetworkMode returns the settings when the command line asked for
	// network mode, or nil for the usual local mode.
	NetworkMode(log *slog.Logger) (*NetworkConfig, error)
}

// NetworkConfig is how a network service is reached and who may sign in.
type NetworkConfig struct {
	// Listener accepts the HTTPS connections (TLS already set up).
	Listener net.Listener
	// URL is the address people open, e.g. "https://bs.example.com:8443/".
	URL string
	// Hosts are the Host header values the server answers, e.g.
	// "bs.example.com:8443" (with the port unless it is 443).
	Hosts []string
	// Authenticate checks a username and password; nil error means signed
	// in. Required. It should take about as long for an unknown user as a
	// known one.
	Authenticate func(ctx context.Context, username, password string) error
	// Stamp identifies the current state of username's account (e.g. a
	// digest of its password hash), ok false when there is no such account.
	// A session ends at its next request once its account's stamp changes
	// or the account is gone, so a password change or removal signs it out.
	// Required.
	Stamp func(username string) (stamp string, ok bool)
	// SelfSigned says the certificate is self-signed: no HSTS then, so a
	// renewed certificate can still be accepted in the browser.
	SelfSigned bool
	// Servers, when set, are the only vCenters or ESXi hosts anyone signed
	// in may connect to (as typed in Connect: host, or host:port; 443 when
	// left out). Empty: any. Check them with server.CheckServers first.
	Servers []string
	// SessionTTL ends a session this long after sign-in; IdleTTL after this
	// long without a request. Zero means the defaults (12 h, 1 h).
	SessionTTL, IdleTTL time.Duration
	// Guard, when set, wraps the API for signed-in requests (after the
	// token check), e.g. to refuse it while the edition may no longer serve
	// the network. Signing in and the static files are outside it.
	Guard func(http.Handler) http.Handler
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
