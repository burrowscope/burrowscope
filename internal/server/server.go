// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package server is BurrowScope's local HTTP server: it serves the embedded
// single-page app and the JSON API the app talks to.
//
// The server is only for the user who started it. It listens on loopback,
// checks the Host header, and requires a per-run bearer token on every API
// call (see middleware.go and docs/security.md).
package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/burrowscope/burrowscope/demo"
	"github.com/burrowscope/burrowscope/edition"
	"github.com/burrowscope/burrowscope/export"
	"github.com/burrowscope/burrowscope/internal/logbuf"
	"github.com/burrowscope/burrowscope/internal/pins"
	"github.com/burrowscope/burrowscope/internal/prefs"
	"github.com/burrowscope/burrowscope/internal/update"
	"github.com/burrowscope/burrowscope/internal/version"
	"github.com/burrowscope/burrowscope/internal/vsphere"
	"github.com/burrowscope/burrowscope/inventory"
	"github.com/burrowscope/burrowscope/notices"
	"github.com/burrowscope/burrowscope/report"
)

const (
	maxConnectBody = 16 << 10
	// maxImports bounds the scan files read at once: each may take
	// hundreds of megabytes of memory while it is decoded.
	maxImports     = 2
	collectTimeout = 15 * time.Minute
	// filesTimeout bounds listing datastore files, which runs after the
	// scan has been loaded (see startFileScan).
	filesTimeout = 30 * time.Minute
)

// buildReport is report.Build; a variable so tests can count its calls.
var buildReport = report.Build

// maxImportBody bounds a scan file sent to the server. A variable so tests
// can lower it.
var maxImportBody int64 = inventory.MaxScanBytes

// logoutTimeout bounds logging out of vCenter once the request or scan
// that wanted it is over (see cleanupContext). A variable so tests can
// shorten it.
var logoutTimeout = 10 * time.Second

// cleanupContext is for logging out of vCenter even when ctx ended (the
// user left, the scan failed), but not for longer than logoutTimeout: an
// unreachable vCenter must not block the caller, or hold busy, for minutes.
func cleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), logoutTimeout)
}

// Config configures a Server.
type Config struct {
	// Port is the TCP port the listener is bound to; it decides which Host
	// and Origin headers are accepted.
	Port int
	// Token is the API token; empty means generate one.
	Token  string
	Static fs.FS
	Log    *slog.Logger
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// OnTokenRotated is called with the new token when the launch link is
	// redeemed twice and the old token is revoked.
	OnTokenRotated func(token string)
	// OnBootExpired is called once if the launch link expires before any
	// browser used it (e.g. the browser took minutes to start). Without a
	// terminal, that is the only way the user can learn the private link.
	OnBootExpired func()
	// Logs, when set, is served by /api/logs for the live log view.
	Logs *logbuf.Buffer
	// OnQuit, when set, is called (once per request) when the user clicks
	// Quit; it should shut the process down.
	OnQuit func()
	// Edition is the running edition; its extension, if any, adds routes,
	// views and browser modules.
	Edition edition.Edition
	// Network, when set, is network mode: HTTPS, sign-in with a username
	// and password, and these hosts. Port is not used then.
	Network *edition.NetworkConfig
	// Pins keeps the certificates the user trusted, per server. Nil: none
	// are kept, and an untrusted certificate is confirmed at every connect
	// (network mode, where one user's trust must not apply to another's).
	Pins *pins.Store
	// Prefs keeps the theme and the Recent connections for the browser,
	// whose own storage is lost with local mode's port at every run. Nil:
	// the browser keeps them (its storage). Not used in network mode,
	// where one list would show each user's servers to the others.
	Prefs *prefs.Store
	// Update is the opt-in weekly check for a newer version, run by the
	// caller. Nil: no check (e.g. tests). With Prefs it is turned on and
	// off from the app (saved in the preferences); else -update-check.
	Update *update.Checker
}

// Server holds the current scan. At most one scan is loaded at a time.
type Server struct {
	auth    *auth
	static  fs.FS
	log     *slog.Logger
	now     func() time.Time
	hosts   map[string]bool
	origins map[string]bool

	busy atomic.Bool // a collection is running

	// job is the scan running or last run from Connect or Refresh (guarded
	// by mu); nil before the first.
	job *scanJob

	mu      sync.RWMutex
	session *vsphere.Session // nil unless the scan is live
	inv     *inventory.Inventory
	// shown is what the report shows: inv, or what an edition.Combiner
	// made of it (e.g. several vCenters). Exports and the source use it.
	shown *inventory.Inventory
	rep   *report.Report
	// rev changes whenever rep is replaced. Row numbers in row-detail
	// requests belong to one rev, since rows can move between reports.
	rev uint64
	// pending lists views still being collected in the background, and
	// stopFiles cancels that collection; both nil when nothing runs.
	pending   []string
	stopFiles context.CancelFunc
	closing   bool // shutting down: start no background work

	logs     *logbuf.Buffer
	onQuit   func()
	edition  edition.Edition
	logins   *logins      // network mode's sessions; nil in local mode
	lastSeen atomic.Int64 // UnixNano of the last signed-in request

	// life ends at Shutdown, cancelling any scan still running so its
	// vCenter session is logged out before the process exits.
	life    context.Context
	endLife context.CancelFunc

	// buildMu serializes everything that rebuilds the report, so an
	// extension's rebuild and a scan finishing at the same time cannot
	// lose either.
	buildMu sync.Mutex
	// allowed is network mode's allowlist of servers (serverKey to the
	// list as given, for messages); nil: any.
	allowed     map[string]bool
	allowedList []string
	imports     chan struct{} // maxImports slots

	pins   *pins.Store  // nil: pins are not kept (see Config.Pins)
	prefs  *prefs.Store // nil: the browser keeps them (see Config.Prefs)
	update *update.Checker
	// prefsMu orders saves of the preferences with the update check's
	// on/off (see handleSetPrefs).
	prefsMu sync.Mutex
	// offered is the fingerprint of the untrusted certificate last shown
	// for a server (by offerKey), so the user's "Trust and connect" can be
	// told from a fingerprint the browser merely sent (see pinFor).
	offerMu sync.Mutex
	offered map[string]string
}

// New returns a server for the given config.
func New(cfg Config) *Server {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	s := &Server{auth: newAuth(cfg.Token, now(), cfg.OnTokenRotated, cfg.OnBootExpired), static: cfg.Static, log: cfg.Log, now: now, hosts: map[string]bool{}, origins: map[string]bool{},
		imports: make(chan struct{}, maxImports), pins: cfg.Pins, prefs: cfg.Prefs, update: cfg.Update, offered: map[string]string{}}
	s.life, s.endLife = context.WithCancel(context.Background())
	s.logs, s.onQuit, s.edition = cfg.Logs, cfg.OnQuit, cfg.Edition
	s.lastSeen.Store(now().UnixNano())
	if cfg.Network != nil {
		s.prefs = nil
		s.logins = newLogins(cfg.Network)
		if len(cfg.Network.Servers) > 0 {
			s.allowed = map[string]bool{} // fail closed: an allowlist of only bad entries allows nothing
		}
		for _, sv := range cfg.Network.Servers {
			if k, err := serverKey(sv); err == nil { // CheckServers refused the others
				s.allowed[k] = true
				s.allowedList = append(s.allowedList, strings.TrimSpace(sv))
			}
		}
		for _, hp := range cfg.Network.Hosts {
			s.hosts[hp] = true
			s.origins["https://"+hp] = true
		}
		return s
	}
	for _, h := range []string{"127.0.0.1", "localhost", "[::1]"} {
		hp := h + ":" + strconv.Itoa(cfg.Port)
		s.hosts[hp] = true
		s.origins["http://"+hp] = true
	}
	return s
}

// Handler returns the server's root handler.
func (s *Server) Handler() http.Handler {
	api := http.NewServeMux()
	api.HandleFunc("GET /api/state", s.handleState)
	api.HandleFunc("POST /api/connect", s.handleConnect)
	api.HandleFunc("POST /api/demo", s.handleDemo)
	api.HandleFunc("POST /api/import", s.handleImport)
	api.HandleFunc("POST /api/refresh", s.handleRefresh)
	api.HandleFunc("GET /api/scan", s.handleScan)
	api.HandleFunc("POST /api/scan/cancel", s.handleScanCancel)
	api.HandleFunc("POST /api/disconnect", s.handleDisconnect)
	api.HandleFunc("GET /api/logs", s.handleLogs)
	api.HandleFunc("POST /api/ping", s.handlePing)
	api.HandleFunc("POST /api/quit", s.handleQuit)
	api.HandleFunc("POST /api/logout", s.handleLogout)
	api.HandleFunc("GET /api/prefs", s.handlePrefs)
	api.HandleFunc("POST /api/prefs", s.handleSetPrefs)
	// Scan data, compressed when the browser accepts it (see gzipped:
	// never a response with a secret in it). XLSX is a zip already.
	api.HandleFunc("GET /api/overview", gzipped(s.handleOverview))
	api.HandleFunc("GET /api/views", gzipped(s.handleViews))
	api.HandleFunc("GET /api/views/{id}", gzipped(s.handleView))
	api.HandleFunc("GET /api/views/{id}/rows/{n}", gzipped(s.handleRowDetail))
	api.HandleFunc("GET /api/export/csv/{id}", gzipped(s.handleExportCSV))
	api.HandleFunc("GET /api/export/xlsx", s.handleExportXLSX)
	api.HandleFunc("GET /api/export/json", gzipped(s.handleExportJSON))
	if ext := s.edition.Ext; ext != nil {
		ext.Routes(api, host{s})
	}
	api.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) { writeError(w, http.StatusNotFound, "no such endpoint") })

	root := http.NewServeMux()
	root.Handle("GET /api/auth", s.originGuard(http.HandlerFunc(s.handleAuthInfo)))
	if s.logins != nil {
		root.Handle("POST /api/login", s.originGuard(http.HandlerFunc(s.handleLogin)))
	} else {
		root.Handle("POST /api/session", s.originGuard(http.HandlerFunc(s.handleSession)))
	}
	var guarded http.Handler = api
	if s.logins != nil && s.logins.cfg.Guard != nil {
		guarded = s.logins.cfg.Guard(api)
	}
	root.Handle("/api/", s.originGuard(s.tokenGuard(guarded)))
	// The app's static files hold no data, so they need no token; every
	// piece of inventory comes from the guarded API.
	root.Handle("/", getOnly(http.FileServerFS(s.static)))
	// The licenses of the software built in: public text, like the app's
	// files (notices.Text, which an edition may replace).
	root.Handle("/third-party-notices.txt", getOnly(http.HandlerFunc(handleNotices)))
	if s.prefs != nil {
		root.HandleFunc("GET /{$}", s.handleIndex)
	}
	if ext := s.edition.Ext; ext != nil {
		root.Handle("/ext/", getOnly(http.StripPrefix("/ext/", http.FileServerFS(ext.Assets()))))
	}

	return securityHeaders(s.hostCheck(accessLog(s.log, s.removeWorkers(root))), s.logins != nil && !s.logins.cfg.SelfSigned)
}

// LoadDemo replaces the current scan with demo data.
func (s *Server) LoadDemo() { s.load(demo.Inventory(s.now()), nil) }

// Shutdown is Close for when the process exits: a scan that finishes
// afterwards starts no background work on the closed session. Logging out
// gets at most logoutTimeout of ctx, so an unreachable vCenter can't use
// up the time the edition's extension has to close (e.g. to finish saving
// a scan); the extension gets the rest of ctx.
func (s *Server) Shutdown(ctx context.Context) {
	s.mu.Lock()
	s.closing = true
	s.mu.Unlock()
	s.endLife()
	logout, cancel := context.WithTimeout(ctx, logoutTimeout)
	s.waitScan(logout) // cancelled by endLife; it logs out a session it opened
	s.Close(logout)
	cancel()
	if c, ok := s.edition.Ext.(edition.Closer); ok {
		c.Close(ctx)
	}
}

// Close logs out of any live vSphere session.
func (s *Server) Close(ctx context.Context) {
	s.mu.Lock()
	sess := s.session
	s.session = nil
	s.stopFileScanLocked()
	s.mu.Unlock()
	if sess != nil {
		if err := sess.Logout(ctx); err != nil {
			s.log.Warn("vSphere logout failed", "err", err)
		}
	}
}

// handleNotices serves the third-party notices as plain text.
func handleNotices(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, notices.Text)
}

func getOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) load(inv *inventory.Inventory, sess *vsphere.Session) {
	s.buildMu.Lock()
	defer s.buildMu.Unlock()
	rep, view := s.build(inv)
	s.mu.Lock()
	if s.closing && sess != nil {
		// The scan finished after Shutdown already logged out: don't
		// keep a session nobody will close.
		s.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = sess.Logout(ctx)
		return
	}
	old := s.session
	s.inv, s.shown, s.rep, s.session = inv, view, rep, sess
	s.rev++
	s.stopFileScanLocked() // it belongs to the scan being replaced
	s.mu.Unlock()
	if old != nil && old != sess {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = old.Logout(ctx)
		}()
	}
}

// startFileScan lists datastore files in the background for the scan just
// loaded as inv, then rebuilds the report with them. Until then the
// user works with everything else, and /api/state reports the views as
// pending. A newer scan, disconnect or shutdown cancels it.
func (s *Server) startFileScan(fs *vsphere.FileScan, inv *inventory.Inventory) {
	ctx, cancel := context.WithTimeout(context.Background(), filesTimeout)
	s.mu.Lock()
	if s.inv != inv || s.closing { // replaced, or shutting down, before we got here
		s.mu.Unlock()
		cancel()
		return
	}
	s.pending, s.stopFiles = fs.Views(), cancel
	s.mu.Unlock()
	go func() {
		defer cancel()
		next := fs.Run(ctx, inv)
		if next == nil {
			return
		}
		s.buildMu.Lock()
		defer s.buildMu.Unlock()
		s.mu.RLock()
		current := s.inv
		s.mu.RUnlock()
		if current != inv {
			return
		}
		rep, view := s.build(next)
		s.mu.Lock()
		s.inv, s.shown, s.rep, s.pending, s.stopFiles = next, view, rep, nil, nil
		s.rev++
		s.mu.Unlock()
	}()
}

// stopFileScanLocked cancels a background file scan. Caller holds s.mu.
func (s *Server) stopFileScanLocked() {
	if s.stopFiles != nil {
		s.stopFiles()
	}
	s.pending, s.stopFiles = nil, nil
}

// build derives the report, plus whatever the edition's extension adds,
// and returns it with the inventory it shows (see Server.shown). Callers
// hold buildMu.
func (s *Server) build(inv *inventory.Inventory) (*report.Report, *inventory.Inventory) {
	view := inv
	if c, ok := s.edition.Ext.(edition.Combiner); ok {
		if v := c.Combine(inv); v != nil {
			view = v
		}
	}
	// Ages are as of the scan, not of now: a saved scan opened months
	// later must not show months-older snapshots or findings it didn't have.
	asOf := view.AsOf(s.now())
	var rep *report.Report
	if rc, ok := s.edition.Ext.(edition.ReportCombiner); ok && view != inv {
		rep = rc.CombinedReport(view, asOf)
	}
	if rep == nil {
		rep = buildReport(view, asOf)
	}
	if ext := s.edition.Ext; ext != nil {
		ext.Augment(rep, view)
	}
	return rep, view
}

// rebuild rebuilds the loaded scan's report, e.g. after an extension's
// state changed. It returns false if no scan is loaded.
func (s *Server) rebuild() bool {
	s.buildMu.Lock()
	defer s.buildMu.Unlock()
	s.mu.RLock()
	inv := s.inv
	s.mu.RUnlock()
	if inv == nil {
		return false
	}
	rep, view := s.build(inv)
	s.mu.Lock()
	s.rep, s.shown = rep, view
	s.rev++
	s.mu.Unlock()
	return true
}

func (s *Server) current() (*inventory.Inventory, *vsphere.Session) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.inv, s.session
}

// ---- handlers ----

type stateResponse struct {
	Version string      `json:"version"`
	Edition editionInfo `json:"edition"`
	// Network mode: who this is, and who is signed in now.
	Network   bool              `json:"network,omitempty"`
	User      string            `json:"user,omitempty"`
	Users     []string          `json:"users,omitempty"`
	Loaded    bool              `json:"loaded"`
	Busy      bool              `json:"busy"`
	Live      bool              `json:"live"`
	Source    *inventory.Source `json:"source,omitempty"`
	ViewCount int               `json:"viewCount"`
	// Pending lists view IDs still being collected in the background.
	Pending []string `json:"pending,omitempty"`
	// Ext is the edition extension's own state.
	Ext any `json:"ext,omitempty"`
	// Prefs are the saved preferences when BurrowScope keeps them (see
	// Config.Prefs); absent, the browser keeps them.
	Prefs *prefs.Prefs `json:"prefs,omitempty"`
	// Update is the weekly update check's state (see Config.Update).
	Update *update.Status `json:"update,omitempty"`
}

type editionInfo struct {
	Name string `json:"name"`
	// Scripts are module URLs the page imports to add the edition's UI.
	Scripts []string `json:"scripts,omitempty"`
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	view, rep, sess := s.shown, s.rep, s.session
	s.mu.RUnlock()
	resp := stateResponse{Version: version.Version, Edition: editionInfo{Name: s.edition.Name}, Busy: s.busy.Load(), Live: sess != nil}
	if s.logins != nil {
		resp.Network, resp.User, resp.Users = true, signedIn(r), s.logins.users(s.now())
	}
	if view != nil {
		resp.Loaded, resp.Source, resp.ViewCount = true, &view.Source, len(rep.Views)
	}
	if ext := s.edition.Ext; ext != nil {
		for _, p := range ext.Scripts() {
			resp.Edition.Scripts = append(resp.Edition.Scripts, "/ext/"+p)
		}
		resp.Ext = ext.State()
	}
	s.mu.RLock()
	resp.Pending = s.pending
	s.mu.RUnlock()
	if s.prefs != nil {
		p := s.getPrefs()
		resp.Prefs = &p
	}
	if s.update != nil {
		st := s.update.Status()
		resp.Update = &st
	}
	writeJSON(w, http.StatusOK, resp)
}

type connectRequest struct {
	Server   string `json:"server"`
	Username string `json:"username"`
	Password string `json:"password"`
	// Fingerprint pins a certificate this computer does not trust (SHA-256).
	Fingerprint string `json:"fingerprint"`
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	var req connectRequest
	if !decodeJSON(w, r, maxConnectBody, &req) {
		return
	}
	if _, err := vsphere.ParseServer(req.Server); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Username) == "" {
		writeError(w, http.StatusBadRequest, "username is required")
		return
	}
	confirmed, err := vsphere.ParseFingerprint(req.Fingerprint)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.serverAllowed(req.Server); err != nil {
		s.writeConnectError(w, err)
		return
	}
	key, err := serverKey(req.Server)
	if err != nil {
		writeError(w, http.StatusBadRequest, vsphere.ErrInvalidServer.Error())
		return
	}
	offer := offerKey(signedIn(r), key)
	pin := s.pinFor(offer, key, confirmed)
	s.collect(w, r, strings.TrimSpace(req.Server), func(ctx context.Context) (*vsphere.Session, error) {
		sess, err := vsphere.Connect(ctx, vsphere.Credentials{
			Server: req.Server, Username: strings.TrimSpace(req.Username), Password: req.Password, Fingerprint: pin,
		})
		if cert := (*vsphere.UntrustedCertError)(nil); errors.As(err, &cert) {
			s.offer(offer, cert.Fingerprint)
		}
		return sess, err
	}, false)
}

// maxOffers bounds the certificates remembered as shown; past it they are
// forgotten, and the user is asked again.
const maxOffers = 256

// offerKey names a server for one user (none in local mode), so in network
// mode one user can't confirm a certificate shown to another.
func offerKey(user, server string) string { return user + "\x00" + server }

// offer records the certificate an untrusted-certificate answer shows.
func (s *Server) offer(key, fp string) {
	s.offerMu.Lock()
	defer s.offerMu.Unlock()
	if len(s.offered) >= maxOffers {
		clear(s.offered)
	}
	s.offered[key] = fp
}

// pinFor is the pin a connect uses. A fingerprint from the browser counts
// only as the user's answer to the certificate this server last showed
// them for that server ("Trust and connect"): then it is used, and saved
// when pins are kept. Otherwise it is ignored, so a page that planted one
// (e.g. in the browser's storage) can't make BurrowScope trust a
// certificate; the saved pin, if any, is used instead.
func (s *Server) pinFor(offer, key, confirmed string) string {
	if confirmed != "" {
		s.offerMu.Lock()
		shown := s.offered[offer]
		delete(s.offered, offer) // one answer per showing
		s.offerMu.Unlock()
		if shown == confirmed {
			if s.pins != nil {
				if err := s.pins.Set(key, confirmed); err != nil {
					s.log.Warn("could not save the trusted certificate; it is used for this connection only", "server", key, "err", err)
				}
			}
			return confirmed
		}
		s.log.Warn("ignoring a certificate fingerprint that was not just confirmed", "server", key)
	}
	if s.pins == nil {
		return ""
	}
	pin, err := s.pins.Get(key)
	if err != nil {
		s.log.Warn("could not read trusted certificates", "err", err)
	}
	return pin
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	_, sess := s.current()
	if sess == nil {
		writeError(w, http.StatusConflict, "only a live connection can be refreshed")
		return
	}
	s.collect(w, r, sess.Server(), func(context.Context) (*vsphere.Session, error) { return sess, nil }, true)
}

// scanWait is how long a connect or refresh request waits for its scan
// before it answers 202 {"scanning": true} and leaves the page to follow
// the scan with GET /api/scan. Well under the 60 s a reverse proxy
// commonly gives a request. A variable so tests can shorten it.
var scanWait = 20 * time.Second

// scanJob is a scan the server runs on its own, not in the request that
// started it: a reverse proxy dropping that request (or the page going
// away) must not stop it. It ends by itself (collectTimeout), when the
// user cancels it (POST /api/scan/cancel) or at Shutdown.
type scanJob struct {
	id     string // names it to whoever follows or cancels it
	server string
	cancel context.CancelFunc
	done   chan struct{} // closed once it has finished and the fields below are set
	// ok: the scan was loaded, and the answer is the state (as of when it
	// is asked). Otherwise the answer is the error the request would have
	// had: status, header and body.
	ok     bool
	status int
	header http.Header
	body   []byte
}

func (j *scanJob) finished() bool {
	select {
	case <-j.done:
		return true
	default:
		return false
	}
}

// scanning is the answer while a scan runs.
type scanning struct {
	Scanning bool   `json:"scanning"`
	ID       string `json:"id"`
	Server   string `json:"server"`
}

// scanIDs numbers scan jobs. A page follows the job it started by its
// number, so it never takes a later scan's answer for its own.
var scanIDs atomic.Uint64

// collect starts one scan of server. Only one may run at a time. refresh
// also rescans what an edition.Rescanner holds, before the report is
// rebuilt. The request is answered as the scan ends, or after scanWait
// with 202 (see scanWait).
func (s *Server) collect(w http.ResponseWriter, r *http.Request, server string, open func(context.Context) (*vsphere.Session, error), refresh bool) {
	if !s.busy.CompareAndSwap(false, true) {
		writeError(w, http.StatusConflict, "a scan is already running")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), collectTimeout)
	job := &scanJob{id: strconv.FormatUint(scanIDs.Add(1), 10), server: server, cancel: cancel, done: make(chan struct{})}
	s.mu.Lock()
	s.job = job
	s.mu.Unlock()
	go s.runScan(ctx, job, open, refresh)

	wait := time.NewTimer(scanWait)
	defer wait.Stop()
	select {
	case <-job.done:
		s.writeScanResult(w, r, job)
	case <-wait.C:
		writeJSON(w, http.StatusAccepted, scanning{Scanning: true, ID: job.id, Server: job.server})
	case <-r.Context().Done(): // the caller left; the scan goes on
	}
}

// runScan runs job and records its answer.
func (s *Server) runScan(ctx context.Context, job *scanJob, open func(context.Context) (*vsphere.Session, error), refresh bool) {
	rec := &recorder{header: http.Header{}, status: http.StatusOK}
	var opened *vsphere.Session // the session the scan opened, once it has
	defer func() {
		// The scan runs outside any request: a panic in it (a vCenter
		// answer the collector didn't expect) must not end the process,
		// nor leave the server busy for good.
		if p := recover(); p != nil {
			s.log.Error("scan failed", "panic", p, "stack", string(debug.Stack()))
			if _, cur := s.current(); opened != nil && opened != cur {
				cctx, cancel := cleanupContext(ctx)
				_ = opened.Logout(cctx)
				cancel()
			}
			job.ok = false
			rec = &recorder{header: http.Header{}}
			writeError(rec, http.StatusInternalServerError, "The scan failed unexpectedly; BurrowScope's log has the details.")
		}
		job.cancel()
		job.status, job.header, job.body = rec.status, rec.header, rec.body.Bytes()
		s.busy.Store(false)
		close(job.done)
	}()
	defer context.AfterFunc(s.life, job.cancel)()
	job.ok = s.scan(ctx, rec, func(ctx context.Context) (*vsphere.Session, error) {
		sess, err := open(ctx)
		opened = sess
		return sess, err
	}, refresh)
}

// scan opens a session and scans it, then loads the scan. It reports
// whether it did; if not, it has written why to w.
func (s *Server) scan(ctx context.Context, w http.ResponseWriter, open func(context.Context) (*vsphere.Session, error), refresh bool) bool {
	sess, err := open(ctx)
	if err != nil {
		s.writeConnectError(w, err)
		return false
	}
	s.log.Info("scanning", "server", sess.Server(), "user", sess.Username())
	inv, files, err := sess.Collect(ctx, s.log)
	if err != nil {
		s.log.Warn("scan failed", "server", sess.Server(), "err", err)
		if refresh && errors.Is(err, edition.ErrSessionExpired) && s.dropSession(sess) {
			// The password isn't kept, so the session can't be renewed:
			// let it go, keep the scan open (no longer live), and say so.
			writeError(w, http.StatusBadGateway, "Your vCenter session has expired, so "+sess.Server()+" can't be scanned again. The scan stays open; connect again to refresh it.")
			return false
		}
		_, cur := s.current()
		if cur != sess {
			cctx, cancel := cleanupContext(ctx)
			_ = sess.Logout(cctx)
			cancel()
		}
		writeError(w, http.StatusBadGateway, friendlyError(err))
		return false
	}
	if rs, ok := s.edition.Ext.(edition.Rescanner); ok && refresh {
		rs.Rescan(ctx)
	}
	s.load(inv, sess)
	if files != nil {
		s.startFileScan(files, inv)
	}
	s.log.Info("scan complete", "server", sess.Server(), "vms", len(inv.VMs), "hosts", len(inv.Hosts), "took", inv.Source.Duration.Round(time.Second))
	return true
}

// writeScanResult answers with how job ended: the state if it loaded,
// else its error.
func (s *Server) writeScanResult(w http.ResponseWriter, r *http.Request, job *scanJob) {
	if job.ok {
		s.handleState(w, r)
		return
	}
	for k, v := range job.header {
		w.Header()[k] = v
	}
	w.WriteHeader(job.status)
	_, _ = w.Write(job.body)
}

// handleScan follows the scan ?id= that a connect or refresh answered 202
// for: 202 again while it runs, then what that request would have
// answered had it waited (the state, or the error). The last scan's
// answer stays until the next scan starts; then the old id is not found.
func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	job := s.scanJob(r)
	switch {
	case job == nil:
		writeError(w, http.StatusNotFound, "no such scan")
	case job.finished():
		s.writeScanResult(w, r, job)
	default:
		writeJSON(w, http.StatusAccepted, scanning{Scanning: true, ID: job.id, Server: job.server})
	}
}

// handleScanCancel stops the running scan: ?id='s, or without an id
// whichever runs (the page knows no id before the first 202). Following it
// (GET /api/scan) then says it was cancelled.
func (s *Server) handleScanCancel(w http.ResponseWriter, r *http.Request) {
	job := s.scanJob(r)
	if r.URL.Query().Get("id") == "" {
		s.mu.RLock()
		job = s.job
		s.mu.RUnlock()
	}
	if job == nil || job.finished() {
		writeError(w, http.StatusConflict, "no scan is running")
		return
	}
	job.cancel()
	writeJSON(w, http.StatusAccepted, scanning{Scanning: true, ID: job.id, Server: job.server})
}

// scanJob is the scan job named by the request's ?id=, if it is the
// latest; nil otherwise.
func (s *Server) scanJob(r *http.Request) *scanJob {
	s.mu.RLock()
	job := s.job
	s.mu.RUnlock()
	if job == nil || r.URL.Query().Get("id") != job.id {
		return nil
	}
	return job
}

// waitScan waits until the running scan, if any, has finished, or ctx ends.
func (s *Server) waitScan(ctx context.Context) {
	s.mu.RLock()
	job := s.job
	s.mu.RUnlock()
	if job != nil {
		select {
		case <-job.done:
		case <-ctx.Done():
		}
	}
}

// recorder keeps a scan job's answer until someone asks for it.
type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (r *recorder) Header() http.Header         { return r.header }
func (r *recorder) Write(b []byte) (int, error) { return r.body.Write(b) }
func (r *recorder) WriteHeader(status int)      { r.status = status }

// dropSession forgets sess, which vCenter no longer knows, if it is still
// the loaded scan's, and reports whether it was: the scan stays open but
// isn't live any more. Logging it out then fails, but stops its keep-alive.
func (s *Server) dropSession(sess *vsphere.Session) bool {
	s.mu.Lock()
	if s.session != sess {
		s.mu.Unlock()
		return false
	}
	s.session = nil
	s.stopFileScanLocked() // it lists with the same session
	s.mu.Unlock()
	ctx, cancel := cleanupContext(s.life)
	defer cancel()
	_ = sess.Logout(ctx)
	return true
}

// certInfo is an untrusted certificate, shown so the user can check its
// fingerprint and pin it. Subject and issuer come from the server and are
// untrusted text.
type certInfo struct {
	Host        string `json:"host"`
	Fingerprint string `json:"fingerprint"`
	Subject     string `json:"subject"`
	Issuer      string `json:"issuer"`
	NotAfter    string `json:"notAfter"`
	Expired     bool   `json:"expired"`
	Changed     bool   `json:"changed"`
}

type untrustedCertResponse struct {
	Error       string   `json:"error"`
	Certificate certInfo `json:"certificate"`
}

func untrustedResponse(c *vsphere.UntrustedCertError) untrustedCertResponse {
	msg := "This computer does not trust the certificate of " + c.Host + ". Check its fingerprint before you trust it."
	if c.Changed {
		msg = "The certificate of " + c.Host + " is not the one you trusted before. If nobody replaced it, someone may be intercepting the connection."
	}
	return untrustedCertResponse{Error: msg, Certificate: certInfo{
		Host: c.Host, Fingerprint: c.Fingerprint, Subject: c.Subject, Issuer: c.Issuer,
		NotAfter: c.NotAfter.UTC().Format("2006-01-02"), Expired: time.Now().After(c.NotAfter), Changed: c.Changed,
	}}
}

// writeConnectError answers a failed connect or scan: an untrusted
// certificate for the user to check and pin, or a friendly message. In
// network mode the message doesn't carry the error's detail: "connection
// refused" or a TLS error from any address someone types would map what
// listens where on the server's network. The detail is logged instead.
func (s *Server) writeConnectError(w http.ResponseWriter, err error) {
	s.log.Info("vSphere connect failed", "err", err)
	var input edition.InputError
	if errors.As(err, &input) {
		writeError(w, http.StatusBadRequest, input.Error())
		return
	}
	var notAllowed *serverNotAllowedError
	if errors.As(err, &notAllowed) {
		writeError(w, http.StatusForbidden, notAllowed.Error())
		return
	}
	var cert *vsphere.UntrustedCertError
	if errors.As(err, &cert) {
		writeJSON(w, http.StatusBadGateway, untrustedResponse(cert))
		return
	}
	if s.logins != nil && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
		writeError(w, http.StatusBadGateway, "Could not connect or sign in. Check the server's name and port, and the username and password; this BurrowScope server's log has the details.")
		return
	}
	writeError(w, http.StatusBadGateway, friendlyError(err))
}

// serverNotAllowedError is a connect to a server network mode's allowlist
// doesn't have.
type serverNotAllowedError struct{ allowed []string }

func (e *serverNotAllowedError) Is(target error) bool { return target == edition.ErrServerNotAllowed }

func (e *serverNotAllowedError) Error() string {
	return "This BurrowScope server only connects to: " + strings.Join(e.allowed, ", ") + "."
}

// serverKey is how a server is compared with the allowlist: its host,
// lower case, and port (443 when left out), so "VC1.corp" and
// "vc1.corp:443" are the same server.
func serverKey(server string) (string, error) {
	u, err := vsphere.ParseServer(server)
	if err != nil {
		return "", err
	}
	// The port as a number, so "0443" is 443 too.
	port, err := strconv.Atoi(cmp.Or(u.Port(), "443"))
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), strconv.Itoa(port)), nil
}

// CheckServers checks a network-mode allowlist (edition.NetworkConfig.Servers).
func CheckServers(servers []string) error {
	for _, sv := range servers {
		if _, err := serverKey(sv); err != nil {
			return fmt.Errorf("%q is not a server name or address (host, or host:port)", sv)
		}
	}
	return nil
}

// serverAllowed refuses a server the allowlist doesn't have (network mode
// with an allowlist only).
func (s *Server) serverAllowed(server string) error {
	if s.allowed == nil {
		return nil
	}
	if k, err := serverKey(server); err == nil && s.allowed[k] {
		return nil
	}
	return &serverNotAllowedError{allowed: s.allowedList}
}

func friendlyError(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "The scan took too long and was stopped."
	case errors.Is(err, context.Canceled):
		return "The scan was cancelled."
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return "Could not find that server name: " + dns.Name
	}
	return err.Error()
}

// notBusy refuses state changes while a scan runs, so a finishing scan
// cannot resurrect a session the user just closed or replaced.
func (s *Server) notBusy(w http.ResponseWriter) bool {
	if s.busy.Load() {
		writeError(w, http.StatusConflict, "a scan is running; wait for it to finish")
		return false
	}
	return true
}

func (s *Server) handleDemo(w http.ResponseWriter, r *http.Request) {
	if !s.notBusy(w) {
		return
	}
	s.LoadDemo()
	s.handleState(w, r)
}

// decodeScan reads a saved scan from the request. Scan files are
// untrusted (anyone can send you one), so size and shape are checked.
func (s *Server) decodeScan(w http.ResponseWriter, r *http.Request) (*inventory.Inventory, bool) {
	select {
	case s.imports <- struct{}{}:
		defer func() { <-s.imports }()
	default:
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusServiceUnavailable, "Other scan files are being opened right now; try again in a moment.")
		return nil, false
	}
	// inventory.Decode enforces the object-count caps while it reads, so a
	// small file can't decode into gigabytes before they are checked.
	inv, err := inventory.Decode(http.MaxBytesReader(w, r.Body, maxImportBody))
	if err != nil {
		writeScanError(w, err)
		return nil, false
	}
	inv.MarkImported()
	return inv, true
}

// writeScanError answers a scan that inventory.Decode refused.
func writeScanError(w http.ResponseWriter, err error) {
	var tooBig *http.MaxBytesError
	var version *inventory.VersionError
	switch {
	case errors.As(err, &tooBig):
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
	case errors.Is(err, inventory.ErrTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
	case errors.As(err, &version), errors.Is(err, inventory.ErrBadSources):
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		writeError(w, http.StatusBadRequest, "invalid JSON body")
	}
}

func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	if !s.notBusy(w) {
		return
	}
	inv, ok := s.decodeScan(w, r)
	if !ok {
		return
	}
	s.load(inv, nil)
	s.handleState(w, r)
}

func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	if !s.notBusy(w) {
		return
	}
	ctx, cancel := cleanupContext(r.Context())
	defer cancel()
	s.Close(ctx)
	s.unload()
	s.handleState(w, r)
}

// unload forgets the scan and the extension's per-scan state.
func (s *Server) unload() {
	s.buildMu.Lock()
	defer s.buildMu.Unlock()
	s.mu.Lock()
	s.inv, s.shown, s.rep = nil, nil, nil
	s.rev++
	s.mu.Unlock()
	if ext := s.edition.Ext; ext != nil {
		ext.Reset()
	}
}

// report returns the inventory the report shows (see Server.shown) and the
// report, or writes 409 when no scan is loaded.
func (s *Server) report(w http.ResponseWriter) (*inventory.Inventory, *report.Report, bool) {
	s.mu.RLock()
	inv, rep := s.shown, s.rep
	s.mu.RUnlock()
	if rep == nil {
		writeError(w, http.StatusConflict, "no scan loaded")
		return nil, nil, false
	}
	return inv, rep, true
}

func (s *Server) handleOverview(w http.ResponseWriter, _ *http.Request) {
	if _, rep, ok := s.report(w); ok {
		writeJSON(w, http.StatusOK, rep.Overview)
	}
}

func (s *Server) handleViews(w http.ResponseWriter, _ *http.Request) {
	if _, rep, ok := s.report(w); ok {
		writeJSON(w, http.StatusOK, rep.Summaries())
	}
}

func (s *Server) view(w http.ResponseWriter, r *http.Request) (report.View, *inventory.Inventory, bool) {
	inv, rep, ok := s.report(w)
	if !ok {
		return report.View{}, nil, false
	}
	v, ok := rep.View(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "no such view")
		return report.View{}, nil, false
	}
	return v, inv, true
}

// handleView sends a view with the report revision its rows belong to.
func (s *Server) handleView(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	rep, rev := s.rep, s.rev
	s.mu.RUnlock()
	if rep == nil {
		writeError(w, http.StatusConflict, "no scan loaded")
		return
	}
	v, ok := rep.View(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "no such view")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		report.View
		Rev uint64 `json:"rev"`
	}{v, rev})
}

// handleRowDetail serves one row's detail panel. n is the row's position
// in the view as /api/views/{id} returned it, and rev that response's rev:
// if the report has been replaced since (e.g. datastore files arrived), the
// rows may have moved, so 412 tells the page to reload the view.
func (s *Server) handleRowDetail(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	rep, rev := s.rep, s.rev
	s.mu.RUnlock()
	if rep == nil {
		writeError(w, http.StatusConflict, "no scan loaded")
		return
	}
	if r.URL.Query().Get("rev") != strconv.FormatUint(rev, 10) {
		writeError(w, http.StatusPreconditionFailed, "the scan has changed since this view was loaded")
		return
	}
	n, err := strconv.Atoi(r.PathValue("n"))
	detail, found := rep.RowDetail(r.PathValue("id"), n)
	if err != nil || !found {
		writeError(w, http.StatusNotFound, "no such row")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Detail []report.Section `json:"detail"`
	}{detail})
}

func (s *Server) handleExportCSV(w http.ResponseWriter, r *http.Request) {
	v, inv, ok := s.view(w, r)
	if !ok {
		return
	}
	what := v.ID
	if v.Partial != "" {
		// CSV has no place for a note that tools reading it would skip,
		// so the name says the rows are incomplete (see View.Partial).
		what += "-partial"
	}
	attachment(w, "text/csv; charset=utf-8", fileName(inv, what, "csv"))
	if err := export.CSV(w, v); err != nil {
		s.log.Warn("csv export", "err", err)
	}
}

func (s *Server) handleExportXLSX(w http.ResponseWriter, _ *http.Request) {
	inv, rep, ok := s.report(w)
	if !ok {
		return
	}
	attachment(w, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", fileName(inv, "all", "xlsx"))
	if err := export.XLSX(w, rep); err != nil {
		s.log.Warn("xlsx export", "err", err)
	}
}

func (s *Server) handleExportJSON(w http.ResponseWriter, _ *http.Request) {
	inv, _, ok := s.report(w)
	if !ok {
		return
	}
	attachment(w, "application/json", fileName(inv, "scan", "json"))
	if err := json.NewEncoder(w).Encode(inv); err != nil {
		s.log.Warn("json export", "err", err)
	}
}

// fileName builds a download name from safe characters only, so it can be
// placed in Content-Disposition without quoting issues. The time is when
// the scan was collected, in this computer's local time, as in the names
// of Pro's PDF and exports of the same scan.
func fileName(inv *inventory.Inventory, what, ext string) string {
	server := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.' {
			return r
		}
		return '_'
	}, inv.Source.Server)
	if len(server) > 64 {
		server = server[:64]
	}
	at := inv.Source.CollectedAt
	if !at.IsZero() { // unknown stays 00010101-0000 rather than a time zone's offset from it
		at = at.In(downloadZone)
	}
	return fmt.Sprintf("burrowscope-%s-%s-%s.%s", server, what, at.Format("20060102-1504"), ext)
}

// downloadZone is the time zone download names are in: the computer's.
// A variable so a test can fix it without changing time.Local, which every
// goroutine's time.Now reads (a race with any dial still running).
var downloadZone = time.Local

func attachment(w http.ResponseWriter, contentType, name string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
}

// ---- JSON helpers ----

func decodeJSON(w http.ResponseWriter, r *http.Request, limit int64, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	if err := dec.Decode(dst); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
		}
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
