// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package app is the BurrowScope program: flags, the loopback listener,
// the private link, the browser launch and shutdown. Each edition's
// command is a one-line main that calls Main.
package app

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/burrowscope/burrowscope/edition"
	"github.com/burrowscope/burrowscope/internal/browser"
	"github.com/burrowscope/burrowscope/internal/logbuf"
	"github.com/burrowscope/burrowscope/internal/pins"
	"github.com/burrowscope/burrowscope/internal/prefs"
	"github.com/burrowscope/burrowscope/internal/server"
	"github.com/burrowscope/burrowscope/internal/update"
	"github.com/burrowscope/burrowscope/internal/version"
	"github.com/burrowscope/burrowscope/internal/vsphere"
	"github.com/burrowscope/burrowscope/notices"
	"github.com/burrowscope/burrowscope/web"
)

// containerAddr is where -container listens unless -addr says otherwise:
// a fixed port, so it can be published. On a desktop the default is a
// random port per run (listenRandom).
const containerAddr = "127.0.0.1:7600"

// idleQuit: without a terminal (the Windows app) there is no Ctrl+C, so
// BurrowScope quits this long after its last browser tab closed. A var so
// tests can watch it happen.
var idleQuit = 5 * time.Minute

// shutdownTimeout bounds closing the app at exit: logging out of vCenter
// (10 s at most, see server.Server.Shutdown), then the edition's extension
// (Pro waits up to 30 s there for scans being saved to history). The free
// edition has no extension, so it is done as soon as it has logged out.
const shutdownTimeout = 45 * time.Second

// openBrowser is browser.Open; a var so tests never launch a real browser.
var openBrowser = browser.Open

// Main runs BurrowScope as the given edition with the process's arguments
// and returns the exit code.
func Main(ed edition.Edition) int {
	hasConsole := attachConsole()
	args := os.Args[1:]
	if runtime.GOOS == "darwin" {
		args = withoutPSN(args)
	}
	// Opened from Finder: run again in Terminal, which this run hands over to.
	if reopened, err := reopenInTerminal(runtime.GOOS, args); reopened {
		if err != nil {
			fmt.Fprintln(os.Stderr, "burrowscope: opening Terminal:", err)
			return 1
		}
		return 0
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	if cmd, ok := command(ed, args); ok {
		defer stop()
		return runCommand(ctx, cmd, args[1:], os.Stdout, os.Stderr)
	}
	err := run(ctx, ed, args, os.Stdout, os.Stderr, hasConsole)
	stop()
	if err != nil {
		if !hasConsole {
			showMessage("BurrowScope", "BurrowScope could not start: "+err.Error())
		}
		fmt.Fprintln(os.Stderr, "burrowscope:", err)
		return 1
	}
	return 0
}

type options struct {
	addr      string
	noBrowser bool
	demo      bool
	verbose   bool
	version   bool
	notices   bool
	container bool
	// updateCheck turns on the weekly check for a newer version.
	updateCheck bool
}

func parseFlags(ed edition.Edition, args []string, stderr io.Writer) (options, error) {
	var o options
	fs := flag.NewFlagSet("burrowscope", flag.ContinueOnError)
	if f, ok := ed.Ext.(edition.Flagger); ok {
		f.Flags(fs)
	}
	fs.SetOutput(stderr)
	fs.StringVar(&o.addr, "addr", "", "loopback address to listen on (127.0.0.1, ::1 or localhost, with port) (default: a random free port on 127.0.0.1, different each run; 7600 with -container)")
	fs.BoolVar(&o.noBrowser, "no-browser", false, "do not open a web browser; print the link instead")
	fs.BoolVar(&o.demo, "demo", false, "start with demo data loaded")
	fs.BoolVar(&o.verbose, "verbose", false, "log debug detail, including every HTTP request")
	fs.BoolVar(&o.version, "version", false, "print the version and exit")
	fs.BoolVar(&o.updateCheck, "update-check", false, "check once a week for a newer version (asks downloads.burrowscope.com for the latest version number; off by default)")
	fs.BoolVar(&o.notices, "notices", false, "print the third-party notices (the licenses of the software built into BurrowScope) and exit")
	fs.BoolVar(&o.container, "container", false, "run inside a container: listen on all of the container's interfaces at the -addr port, and don't open a browser (refused outside a container)")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: burrowscope [flags]\n\nStarts BurrowScope and opens it in your default browser.\n")
		if c, ok := ed.Ext.(edition.Commander); ok {
			fmt.Fprintf(stderr, "\nCommands (burrowscope <command> -help for theirs):\n")
			for _, cmd := range c.Commands() {
				fmt.Fprintf(stderr, "  %-10s %s\n", cmd.Name, cmd.Summary)
			}
		}
		fmt.Fprintf(stderr, "\nFlags:\n")
		fs.PrintDefaults()
	}
	return o, fs.Parse(args)
}

// run starts BurrowScope and blocks until it is told to stop: Ctrl+C, the
// Quit button, or (without a console) no open page for idleQuit.
func run(ctx context.Context, ed edition.Edition, args []string, stdout, stderr io.Writer, hasConsole bool) error {
	opts, err := parseFlags(ed, args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if opts.version {
		fmt.Fprintf(stdout, "burrowscope %s %s (%s)\n", ed.Name, version.Version, version.Commit)
		return nil
	}
	if opts.notices {
		_, err := io.WriteString(stdout, notices.Text)
		return err
	}

	level := slog.LevelInfo
	if opts.verbose {
		level = slog.LevelDebug
	}
	// The live log in the app keeps every level; the terminal shows level.
	logs := logbuf.New()
	log := slog.New(logs.Handler(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level})))
	ctx, quit := context.WithCancel(ctx)
	defer quit()
	if os.Geteuid() == 0 {
		log.Warn("running as root is not needed and not recommended; run BurrowScope as a normal user")
	}

	// An edition's network mode replaces the loopback listener and the
	// private link with HTTPS and a sign-in.
	if n, ok := ed.Ext.(edition.Network); ok {
		netCfg, err := n.NetworkMode(log)
		if err != nil {
			return err
		}
		if netCfg != nil {
			return serveNetwork(ctx, ed, opts, netCfg, logs, log, stdout)
		}
	}

	var ln net.Listener
	if opts.container {
		if opts.addr == "" {
			opts.addr = containerAddr
		}
		ln, err = listenContainer(ctx, opts.addr)
		opts.noBrowser = true // there is no desktop in a container
	} else {
		ln, err = listen(ctx, opts.addr, log)
	}
	if err != nil {
		return err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	// In a container the listener is on every interface; the link is the
	// one the user opens on the host, where the port is published.
	ip := ln.Addr().(*net.TCPAddr).IP.String()
	if opts.container {
		ip = "127.0.0.1"
	}
	base := "http://" + net.JoinHostPort(ip, strconv.Itoa(port)) + "/"

	var app *server.Server
	cfg := server.Config{
		Port: port, Static: web.Static(), Log: log,
		OnTokenRotated: func(token string) {
			fmt.Fprintf(stdout, "\nAccess was reset. Your new private link:\n\n  %s#token=%s\n\n", base, token)
			if !hasConsole {
				go showMessage("BurrowScope", "Access was reset because the launch link was used twice. Your new private link:\n\n"+base+"#token="+token)
			}
		},
		Logs:    logs,
		OnQuit:  quit,
		Edition: ed,
		Pins:    openPins(opts.container, log),
		Prefs:   openPrefs(opts.container, log),
	}
	cfg.Update = startUpdateCheck(ctx, ed, opts.updateCheck, cfg.Prefs, log)
	if !hasConsole {
		// No terminal to read the link from: show it instead of leaving the
		// "link expired" page as a dead end.
		cfg.OnBootExpired = func() {
			go showMessage("BurrowScope", "The browser took too long to open BurrowScope, so its launch link expired. Open this private link instead:\n\n"+base+"#token="+app.Token())
		}
	}
	app = server.New(cfg)
	if opts.demo {
		app.LoadDemo()
	}

	httpSrv := newHTTPServer(app, log)
	serveErr := make(chan error, 1)
	go func() { serveErr <- httpSrv.Serve(ln) }()

	fmt.Fprintf(stdout, "BurrowScope %s %s is running at %s\n", ed.Name, version.Version, base)
	if opts.container {
		fmt.Fprintf(stdout, "Publish port %d to the host's loopback only, at the same number (docker run -p 127.0.0.1:%d:%d).\n", port, port, port)
	}
	stopHint := "Press Ctrl+C to quit."
	if opts.container {
		stopHint = "Stop the container to quit."
	}
	fmt.Fprintf(stdout, "Your private link (keep it to yourself):\n\n  %s#token=%s\n\n%s\n", base, app.Token(), stopHint)
	if !opts.noBrowser {
		// The browser gets a one-time code, not the token: launcher
		// arguments are visible to other users on this machine.
		if err := openBrowser(ctx, base+"#boot="+app.BootCode()); err != nil {
			log.Warn("could not open a browser; open the link above yourself", "err", err)
			if !hasConsole {
				go showMessage("BurrowScope", "Could not open your web browser. Open this private link yourself:\n\n"+base+"#token="+app.Token())
			}
		}
	}
	if !hasConsole {
		go app.WatchIdle(ctx, idleQuit, quit)
	}

	return waitAndShutdown(ctx, app, httpSrv, serveErr, stdout)
}

// openPins is where the certificates the user trusted are kept: a private
// file in the user's config folder, or memory (for this run only) in a
// container, whose file system is read-only, or when there is no config
// folder.
func openPins(container bool, log *slog.Logger) *pins.Store {
	wellFormed := func(fp string) bool {
		p, err := vsphere.ParseFingerprint(fp)
		return err == nil && p != "" && p == fp
	}
	if container {
		return pins.Open("", wellFormed)
	}
	path, err := pins.DefaultPath()
	if err != nil {
		log.Warn("no config folder: trusted certificates are kept until BurrowScope quits", "err", err)
		return pins.Open("", wellFormed)
	}
	return pins.Open(path, wellFormed)
}

// openPrefs is where the theme and Recent connections are kept: a private
// file in the user's config folder, since local mode's port (and with it
// the browser's storage) changes every run. Nil (the browser keeps them)
// in a container, whose port is fixed and file system read-only, or when
// there is no config folder.
func openPrefs(container bool, log *slog.Logger) *prefs.Store {
	if container {
		return nil
	}
	path, err := prefs.DefaultPath()
	if err != nil {
		log.Warn("no config folder: the theme and Recent are kept by the browser for this run only", "err", err)
		return nil
	}
	return prefs.Open(path)
}

// startUpdateCheck makes the opt-in weekly check for a newer version and
// runs it until ctx ends. It is off unless -update-check or, where the
// preferences are kept (local mode), the user turned it on in the app;
// the last result is kept there too, so a check runs at most weekly.
func startUpdateCheck(ctx context.Context, ed edition.Edition, on bool, store *prefs.Store, log *slog.Logger) *update.Checker {
	o := update.Options{Edition: strings.ToLower(ed.Name), Current: version.Version, Enabled: on, Log: log, BaseURL: ed.Downloads}
	if store != nil {
		p, _ := store.Get() // unreadable: the defaults (the server logs why)
		o.Settable, o.Enabled, o.Saved = true, on || p.UpdateCheck, p.Update
		o.Save = func(saved update.Saved) {
			if err := store.Update(func(p *prefs.Prefs) { p.Update = saved }); err != nil {
				log.Warn("could not save the update check's result", "err", err)
			}
		}
	}
	c := update.New(o)
	go c.Run(ctx)
	return c
}

// Run runs BurrowScope as the given edition with args until ctx ends, as
// Main does but without its console handling: for a service manager
// (e.g. a Windows service), which stops it by cancelling ctx.
func Run(ctx context.Context, ed edition.Edition, args []string, stdout, stderr io.Writer) error {
	return run(ctx, ed, args, stdout, stderr, true)
}

// serveNetwork runs network mode: the edition's HTTPS listener, sign-in
// with a username and password, no private link, no browser, no Quit.
func serveNetwork(ctx context.Context, ed edition.Edition, opts options, n *edition.NetworkConfig, logs *logbuf.Buffer, log *slog.Logger, stdout io.Writer) error {
	if err := server.CheckServers(n.Servers); err != nil {
		return fmt.Errorf("allowed vCenters: %w", err)
	}
	// Sign-in calls both unconditionally: without them the first sign-in
	// would panic rather than the service refusing to start.
	if n.Authenticate == nil || n.Stamp == nil {
		return errors.New("network mode needs Authenticate and Stamp")
	}
	app := server.New(server.Config{Static: web.Static(), Log: log, Logs: logs, Edition: ed, Network: n,
		Update: startUpdateCheck(ctx, ed, opts.updateCheck, nil, log)})
	if opts.demo {
		app.LoadDemo()
	}
	httpSrv := newHTTPServer(app, log)
	serveErr := make(chan error, 1)
	go func() { serveErr <- httpSrv.Serve(n.Listener) }()
	fmt.Fprintf(stdout, "BurrowScope %s %s is serving at %s\nSign in with an account of this server.\n", ed.Name, version.Version, n.URL)
	log.Info("network mode", "url", n.URL, "listen", n.Listener.Addr().String())
	return waitAndShutdown(ctx, app, httpSrv, serveErr, stdout)
}

func newHTTPServer(app *server.Server, log *slog.Logger) *http.Server {
	return &http.Server{
		Handler:           app.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       5 * time.Minute,  // saved-scan uploads can be large
		WriteTimeout:      20 * time.Minute, // a connect request waits for the whole scan
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
}

// waitAndShutdown waits for ctx to end (or the server to fail), then
// shuts down: scans and sessions first, then the listener.
func waitAndShutdown(ctx context.Context, app *server.Server, httpSrv *http.Server, serveErr chan error, stdout io.Writer) error {
	select {
	case err := <-serveErr:
		return err
	case <-ctx.Done():
	}
	fmt.Fprintln(stdout, "\nShutting down…")
	appCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	app.Shutdown(appCtx)
	httpCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(httpCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// listen binds a loopback address. BurrowScope refuses to listen on any
// other interface: the UI accepts vCenter credentials and must not be
// reachable from the network. Without an address (no -addr) it picks a
// random port.
func listen(ctx context.Context, addr string, log *slog.Logger) (net.Listener, error) {
	if addr == "" {
		return listenRandom(ctx, log)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid -addr %q: %w", addr, err)
	}
	if host == "localhost" {
		host = "127.0.0.1" // do not trust name resolution for this
	}
	if ip := net.ParseIP(host); ip == nil || !ip.Equal(net.IPv4(127, 0, 0, 1)) && !ip.Equal(net.IPv6loopback) {
		return nil, fmt.Errorf("-addr must be 127.0.0.1, ::1 or localhost (got %q): BurrowScope is never exposed to the network", host)
	}
	lc := net.ListenConfig{Control: exclusiveBind}
	ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", addr, err)
	}
	return ln, nil
}

// listenRandom binds 127.0.0.1 at a port drawn at random from the dynamic
// range (49152-65535), new each run. A fixed port is an origin anyone can
// serve while BurrowScope isn't running, leaving a service worker or
// storage there for BurrowScope's page to meet later; a port nobody can
// predict leaves nothing to prepare. (The system's own choice for port 0
// is sequential on some systems, so it is only the last resort.)
func listenRandom(ctx context.Context, log *slog.Logger) (net.Listener, error) {
	lc := net.ListenConfig{Control: exclusiveBind}
	for range 50 {
		ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(randomPort())))
		if err == nil {
			return ln, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	log.Info("no random port was free, letting the system pick one")
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen on 127.0.0.1: %w", err)
	}
	return ln, nil
}

// randomPort is a port from 49152-65535, from crypto/rand.
func randomPort() int {
	var b [2]byte
	_, _ = rand.Read(b[:]) // never fails (Go 1.24+)
	return 49152 + int(binary.BigEndian.Uint16(b[:])%16384)
}

// listenContainer binds every interface of the container's own network, at
// the port of addr. Only the container runtime decides what reaches it,
// so the documented run command publishes it to the host's loopback only.
// Outside a container this would expose BurrowScope to the network, so it
// is refused there.
func listenContainer(ctx context.Context, addr string) (net.Listener, error) {
	if !inContainer() {
		return nil, errors.New("-container is only for the BurrowScope container image (Docker or Podman, with " + containerEnv + "=1); on a desktop, run BurrowScope without it")
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid -addr %q: %w", addr, err)
	}
	if port == "0" {
		return nil, errors.New("-container needs a fixed port, so it can be published")
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort(containerHost, port))
	if err != nil {
		return nil, fmt.Errorf("listen on port %s: %w", port, err)
	}
	return ln, nil
}

// containerEnv must be set (to 1) for -container; the image sets it. A
// runtime marker alone is not enough: toolbox and distrobox sessions have
// one too, yet share the host's network.
const containerEnv = "BURROWSCOPE_CONTAINER"

// containerMarkers are the files Docker and Podman create in a container.
// containerHost is the host -container listens on: every interface. Both
// are vars so tests can run container mode on loopback, outside a container.
var (
	containerMarkers = []string{"/.dockerenv", "/run/.containerenv"}
	containerHost    = ""
)

// inContainer reports whether this process runs in a Docker or Podman
// container that opted in to container mode.
func inContainer() bool {
	if os.Getenv(containerEnv) != "1" {
		return false
	}
	for _, marker := range containerMarkers {
		if _, err := os.Stat(marker); err == nil {
			return true
		}
	}
	return false
}

// command finds the edition command args names ("burrowscope scan ..."),
// if the first argument is not a flag.
func command(ed edition.Edition, args []string) (edition.Command, bool) {
	c, ok := ed.Ext.(edition.Commander)
	if !ok || len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return edition.Command{}, false
	}
	for _, cmd := range c.Commands() {
		if cmd.Name == args[0] {
			return cmd, true
		}
	}
	return edition.Command{}, false
}

// runCommand runs an edition command with the program's tools.
func runCommand(ctx context.Context, cmd edition.Command, args []string, stdout, stderr io.Writer) int {
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	tools := edition.Tools{
		Connect: func(ctx context.Context, cred edition.Credentials) (edition.Session, error) {
			return vsphere.Open(ctx, cred, log)
		},
		Log: log,
	}
	return cmd.Run(ctx, tools, args, stdout, stderr)
}
