// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package app

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/burrowscope/burrowscope/edition"
	"github.com/burrowscope/burrowscope/internal/version"
	"github.com/burrowscope/burrowscope/inventory"
	"github.com/burrowscope/burrowscope/notices"
	"github.com/burrowscope/burrowscope/report"
)

// syncBuffer is an output the server's goroutines and the test share.
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// waitFor polls out until it contains want.
func waitFor(t *testing.T, out *syncBuffer, want string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(out.String(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %q in:\n%s", want, out.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// fakeBrowser replaces openBrowser for the test, recording the URLs it
// was given and returning err.
func fakeBrowser(t *testing.T, err error) func() []string {
	t.Helper()
	var mu sync.Mutex
	var urls []string
	old := openBrowser
	t.Cleanup(func() { openBrowser = old })
	openBrowser = func(_ context.Context, u string) error {
		mu.Lock()
		defer mu.Unlock()
		urls = append(urls, u)
		return err
	}
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), urls...)
	}
}

type running struct {
	stdout, stderr *syncBuffer
	cancel         context.CancelFunc
	done           chan error
}

// start runs BurrowScope in the background and waits for its banner.
func start(t *testing.T, ed edition.Edition, args []string, hasConsole bool, banner string) *running {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	r := &running{stdout: &syncBuffer{}, stderr: &syncBuffer{}, cancel: cancel, done: make(chan error, 1)}
	go func() { r.done <- run(ctx, ed, args, r.stdout, r.stderr, hasConsole) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-r.done:
			_ = err // the run's result is each test's to check, not cleanup's
		case <-time.After(15 * time.Second):
			t.Error("run did not stop")
		}
	})
	waitFor(t, r.stdout, banner)
	return r
}

// wait returns run's result.
func (r *running) wait(t *testing.T) error {
	t.Helper()
	select {
	case err := <-r.done:
		r.done <- err // for the cleanup
		return err
	case <-time.After(15 * time.Second):
		t.Fatal("run did not return")
		return nil
	}
}

var linkRE = regexp.MustCompile(`(http://[^\s#]+/)#token=(\S+)`)

// link returns the base URL and token of the last private link printed.
func (r *running) link(t *testing.T) (base, token string) {
	t.Helper()
	m := linkRE.FindAllStringSubmatch(r.stdout.String(), -1)
	if m == nil {
		t.Fatalf("no private link in:\n%s", r.stdout.String())
	}
	last := m[len(m)-1]
	return last[1], last[2]
}

func post(t *testing.T, url, token, body string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func get(t *testing.T, url, token string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestRunEarlyExits(t *testing.T) {
	opened := fakeBrowser(t, nil)
	t.Setenv(containerEnv, "")
	cases := []struct {
		args       []string
		err        string // "" means no error
		out, inErr string
	}{
		{[]string{"-version"}, "", "burrowscope Free " + version.Version + " (" + version.Commit + ")\n", ""},
		{[]string{"-notices"}, "", notices.Text, ""},
		{[]string{"-help"}, "", "", "Usage: burrowscope [flags]"},
		{[]string{"-nope"}, "flag provided but not defined: -nope", "", "Usage: burrowscope [flags]"},
		{[]string{"-demo=maybe"}, `invalid boolean value "maybe" for -demo`, "", ""},
		{[]string{"-addr", "0.0.0.0:0"}, "-addr must be 127.0.0.1, ::1 or localhost (got \"0.0.0.0\")", "", ""},
		{[]string{"-addr", "example.com:7600"}, "BurrowScope is never exposed to the network", "", ""},
		{[]string{"-addr", "7600"}, `invalid -addr "7600"`, "", ""},
		{[]string{"-container"}, "-container is only for the BurrowScope container image", "", ""},
	}
	for _, c := range cases {
		var out, errOut strings.Builder
		err := run(t.Context(), edition.Free(), c.args, &out, &errOut, true)
		switch {
		case c.err == "" && err != nil:
			t.Errorf("%v: %v", c.args, err)
		case c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)):
			t.Errorf("%v: err %v, want %q", c.args, err, c.err)
		}
		if c.out != "" && out.String() != c.out {
			t.Errorf("%v: stdout %q, want %q", c.args, out.String(), c.out)
		}
		if c.inErr != "" && !strings.Contains(errOut.String(), c.inErr) {
			t.Errorf("%v: stderr %q, want %q", c.args, errOut.String(), c.inErr)
		}
		if strings.Contains(out.String(), "#token=") {
			t.Errorf("%v: printed a private link without serving", c.args)
		}
	}
	if u := opened(); len(u) != 0 {
		t.Errorf("a refused start opened a browser: %v", u)
	}
}

// The usual run: a loopback link with the token printed, and only the
// one-time launch code handed to the browser.
func TestRunLocal(t *testing.T) {
	opened := fakeBrowser(t, nil)
	r := start(t, edition.Free(), []string{"-addr", "127.0.0.1:0", "-demo", "-verbose"}, true, "Press Ctrl+C to quit.")
	base, token := r.link(t)
	if !strings.HasPrefix(base, "http://127.0.0.1:") || !strings.Contains(r.stdout.String(), "BurrowScope Free "+version.Version+" is running at "+base+"\n") {
		t.Errorf("banner:\n%s", r.stdout.String())
	}
	urls := opened()
	if len(urls) != 1 || !strings.HasPrefix(urls[0], base+"#boot=") || strings.Contains(urls[0], token) {
		t.Fatalf("browser opened %v; want only %s#boot=<code>, never the token", urls, base)
	}
	boot := strings.TrimPrefix(urls[0], base+"#boot=")

	if code := get(t, base+"api/state", ""); code != http.StatusUnauthorized {
		t.Errorf("state without the token: %d", code)
	}
	if code := get(t, base+"api/views", token); code != http.StatusOK {
		t.Errorf("views with the token: %d", code)
	}
	waitFor(t, r.stderr, "level=DEBUG msg=http") // -verbose logs requests

	// The launch link used twice: the token is rotated and the new link printed.
	if code := post(t, base+"api/session", "", `{"boot":"`+boot+`"}`); code != http.StatusOK {
		t.Fatalf("first boot redemption: %d", code)
	}
	if code := post(t, base+"api/session", "", `{"boot":"`+boot+`"}`); code != http.StatusUnauthorized {
		t.Fatalf("second boot redemption: %d", code)
	}
	waitFor(t, r.stdout, "Access was reset. Your new private link:")
	base2, token2 := r.link(t)
	if base2 != base || token2 == token {
		t.Errorf("new link %s#token=%s after %s#token=%s", base2, token2, base, token)
	}
	if code := get(t, base+"api/views", token); code != http.StatusUnauthorized {
		t.Errorf("old token after rotation: %d", code)
	}

	// The Quit button stops run cleanly.
	if code := post(t, base+"api/quit", token2, ""); code != http.StatusAccepted {
		t.Fatalf("quit: %d", code)
	}
	if err := r.wait(t); err != nil {
		t.Errorf("run: %v", err)
	}
	if !strings.Contains(r.stdout.String(), "\nShutting down…\n") {
		t.Errorf("no shutdown message:\n%s", r.stdout.String())
	}
}

func TestRunNoBrowserStopsOnCancel(t *testing.T) {
	opened := fakeBrowser(t, nil)
	r := start(t, edition.Free(), []string{"-no-browser", "-addr", "localhost:0"}, true, "Press Ctrl+C to quit.")
	if base, _ := r.link(t); !strings.HasPrefix(base, "http://127.0.0.1:") {
		t.Errorf("localhost link %s, want 127.0.0.1", base)
	}
	if u := opened(); len(u) != 0 {
		t.Errorf("-no-browser opened %v", u)
	}
	r.cancel()
	if err := r.wait(t); err != nil {
		t.Errorf("run: %v", err)
	}
}

// Without a console (the Windows app): a failed browser launch is logged,
// and BurrowScope quits by itself once no page is open.
func TestRunWithoutConsoleIdleQuit(t *testing.T) {
	fakeBrowser(t, errors.New("no display"))
	old := idleQuit
	t.Cleanup(func() { idleQuit = old })
	idleQuit = 40 * time.Millisecond
	r := start(t, edition.Free(), []string{"-addr", "127.0.0.1:0"}, false, "Press Ctrl+C to quit.")
	if err := r.wait(t); err != nil {
		t.Errorf("run: %v", err)
	}
	for _, want := range []string{"could not open a browser; open the link above yourself", "no display", "no open BurrowScope page; quitting"} {
		if !strings.Contains(r.stderr.String(), want) {
			t.Errorf("stderr lacks %q:\n%s", want, r.stderr.String())
		}
	}
}

// fakeContainer makes this a container that opted in, with container mode
// listening on loopback instead of every interface.
func fakeContainer(t *testing.T) {
	t.Helper()
	marker := filepath.Join(t.TempDir(), ".dockerenv")
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	oldMarkers, oldHost := containerMarkers, containerHost
	t.Cleanup(func() { containerMarkers, containerHost = oldMarkers, oldHost })
	containerMarkers, containerHost = []string{"/nonexistent/.containerenv", marker}, "127.0.0.1"
	t.Setenv(containerEnv, "1")
}

func TestInContainer(t *testing.T) {
	fakeContainer(t)
	if !inContainer() {
		t.Error("marker and opt-in: not in a container")
	}
	t.Setenv(containerEnv, "true") // only exactly 1 opts in
	if inContainer() {
		t.Error("in a container with " + containerEnv + "=true")
	}
	t.Setenv(containerEnv, "1")
	containerMarkers = []string{"/nonexistent/.dockerenv"}
	if inContainer() {
		t.Error("in a container without a runtime marker")
	}
}

func TestListenContainerRefusals(t *testing.T) {
	fakeContainer(t)
	for addr, want := range map[string]string{
		"127.0.0.1:0": "-container needs a fixed port, so it can be published",
		":0":          "-container needs a fixed port",
		"7600":        `invalid -addr "7600"`,
	} {
		if _, err := listenContainer(t.Context(), addr); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("listenContainer(%q) = %v, want %q", addr, err, want)
		}
	}
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()
	port := strconv.Itoa(busy.Addr().(*net.TCPAddr).Port)
	if _, err := listenContainer(t.Context(), ":"+port); err == nil || !strings.Contains(err.Error(), "listen on port "+port) {
		t.Errorf("busy port: %v", err)
	}
}

// freePort returns a loopback port that was free a moment ago.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestRunContainerMode(t *testing.T) {
	fakeContainer(t)
	opened := fakeBrowser(t, nil)
	port := freePort(t)
	p := strconv.Itoa(port)
	r := start(t, edition.Free(), []string{"-container", "-addr", "0.0.0.0:" + p}, true, "Stop the container to quit.")
	if base, _ := r.link(t); base != "http://127.0.0.1:"+p+"/" {
		t.Errorf("container link base %s", base)
	}
	if want := "Publish port " + p + " to the host's loopback only, at the same number (docker run -p 127.0.0.1:" + p + ":" + p + ")."; !strings.Contains(r.stdout.String(), want) {
		t.Errorf("stdout lacks %q:\n%s", want, r.stdout.String())
	}
	if strings.Contains(r.stdout.String(), "Ctrl+C") {
		t.Error("container mode suggests Ctrl+C")
	}
	if u := opened(); len(u) != 0 {
		t.Errorf("container mode opened a browser: %v", u)
	}
}

func TestListen(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	ln, err := listen(t.Context(), "localhost:0", log)
	if err != nil {
		t.Fatal(err)
	}
	if ip := ln.Addr().(*net.TCPAddr).IP; !ip.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Errorf("localhost bound %v, want 127.0.0.1", ip)
	}
	// A port taken by another listener is an error.
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	if _, err := listen(t.Context(), "127.0.0.1:"+port, log); err == nil || !strings.Contains(err.Error(), "listen on 127.0.0.1:"+port) {
		t.Errorf("busy port: %v", err)
	}
	_ = ln.Close()
}

// Without -addr, each run listens on a port nobody could have predicted
// (and served a page on, leaving a service worker behind for BurrowScope's
// page): random, from the dynamic range, new each time.
func TestRunPicksARandomPort(t *testing.T) {
	fakeBrowser(t, nil)
	seen := map[string]bool{}
	for range 3 {
		r := start(t, edition.Free(), []string{"-no-browser"}, true, "Press Ctrl+C to quit.")
		base, _ := r.link(t)
		u, err := url.Parse(base)
		if err != nil {
			t.Fatal(err)
		}
		if p, _ := strconv.Atoi(u.Port()); u.Hostname() != "127.0.0.1" || p < 49152 || p > 65535 {
			t.Errorf("link %s: want 127.0.0.1 at a port in 49152-65535", base)
		}
		seen[u.Port()] = true
		r.cancel()
		if err := r.wait(t); err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) == 1 {
		t.Errorf("three runs all used port %v", seen)
	}
}

// A container keeps its fixed port, so it can be published.
func TestRunContainerDefaultPort(t *testing.T) {
	fakeContainer(t)
	fakeBrowser(t, nil)
	probe, err := net.Listen("tcp", containerAddr)
	if err != nil {
		t.Skipf("%s is taken here: %v", containerAddr, err)
	}
	_ = probe.Close()
	r := start(t, edition.Free(), []string{"-container"}, true, "Stop the container to quit.")
	if base, _ := r.link(t); base != "http://127.0.0.1:7600/" {
		t.Errorf("container link base %s, want port 7600", base)
	}
}

// nopExt is an extension that adds nothing; the server calls every hook.
type nopExt struct{}

func (nopExt) Routes(*http.ServeMux, edition.Host)          {}
func (nopExt) Augment(*report.Report, *inventory.Inventory) {}
func (nopExt) State() any                                   { return nil }
func (nopExt) Reset()                                       {}
func (nopExt) Assets() fs.FS                                { return nil }
func (nopExt) Scripts() []string                            { return nil }

// networkExt is an edition with a network mode.
type networkExt struct {
	nopExt
	cfg *edition.NetworkConfig
	err error
}

func (n *networkExt) NetworkMode(*slog.Logger) (*edition.NetworkConfig, error) { return n.cfg, n.err }

func TestRunNetworkMode(t *testing.T) {
	opened := fakeBrowser(t, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	url := "http://" + ln.Addr().String() + "/"
	cfg := &edition.NetworkConfig{
		Listener: ln, URL: url, Hosts: []string{ln.Addr().String()},
		Authenticate: func(context.Context, string, string) error { return errors.New("no") },
		Stamp:        func(string) (string, bool) { return "", false },
	}
	ed := edition.Edition{Name: "Net", Ext: &networkExt{cfg: cfg}}
	r := start(t, ed, []string{"-demo"}, true, "Sign in with an account of this server.")
	if want := "BurrowScope Net " + version.Version + " is serving at " + url + "\n"; !strings.Contains(r.stdout.String(), want) {
		t.Errorf("stdout lacks %q:\n%s", want, r.stdout.String())
	}
	if strings.Contains(r.stdout.String(), "#token=") || len(opened()) != 0 {
		t.Error("network mode printed a private link or opened a browser")
	}
	waitFor(t, r.stderr, "msg=\"network mode\"")
	if code := post(t, url+"api/quit", "", ""); code == http.StatusAccepted {
		t.Error("network mode quit from the browser")
	}
	r.cancel()
	if err := r.wait(t); err != nil {
		t.Errorf("run: %v", err)
	}
}

// When the server fails, run returns its error.
func TestRunNetworkServeError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
	ed := edition.Edition{Name: "Net", Ext: &networkExt{cfg: &edition.NetworkConfig{
		Listener: ln, URL: "https://x/",
		Authenticate: func(context.Context, string, string) error { return errors.New("no") },
		Stamp:        func(string) (string, bool) { return "", false },
	}}}
	err = run(t.Context(), ed, nil, io.Discard, io.Discard, true)
	if err == nil || !errors.Is(err, net.ErrClosed) {
		t.Errorf("serve on a closed listener: %v", err)
	}
}

// A bad entry in the allowlist of servers stops network mode at start,
// rather than being dropped (which could leave it open to any server).
func TestRunNetworkBadServers(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	ed := edition.Edition{Name: "Net", Ext: &networkExt{cfg: &edition.NetworkConfig{Listener: ln, URL: "https://x/", Servers: []string{"vc1.example.com", "https://vc2"}}}}
	// Bounded: if it started serving instead, run would only return when
	// stopped, with no error.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err = run(ctx, ed, nil, io.Discard, io.Discard, true)
	if err == nil || !strings.Contains(err.Error(), "https://vc2") {
		t.Errorf("bad server in the allowlist: %v", err)
	}
}

// Without Authenticate or Stamp network mode would panic at the first
// sign-in; it refuses to start instead.
func TestRunNetworkNeedsAuth(t *testing.T) {
	auth := func(context.Context, string, string) error { return errors.New("no") }
	stamp := func(string) (string, bool) { return "", false }
	for name, cfg := range map[string]edition.NetworkConfig{
		"no Authenticate": {Stamp: stamp},
		"no Stamp":        {Authenticate: auth},
	} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		cfg.Listener, cfg.URL = ln, "https://x/"
		ed := edition.Edition{Name: "Net", Ext: &networkExt{cfg: &cfg}}
		// Bounded: if it started serving instead, run would only return
		// when stopped, with no error.
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		err = run(ctx, ed, nil, io.Discard, io.Discard, true)
		cancel()
		_ = ln.Close()
		if err == nil || !strings.Contains(err.Error(), "Authenticate and Stamp") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRunNetworkModeChoice(t *testing.T) {
	fakeBrowser(t, nil)
	bad := edition.Edition{Name: "Net", Ext: &networkExt{err: errors.New("-tls-cert needs -tls-key")}}
	if err := run(t.Context(), bad, nil, io.Discard, io.Discard, true); err == nil || err.Error() != "-tls-cert needs -tls-key" {
		t.Errorf("network mode error: %v", err)
	}
	// No network config: the usual loopback mode with a private link.
	local := edition.Edition{Name: "Net", Ext: &networkExt{}}
	r := start(t, local, []string{"-no-browser", "-addr", "127.0.0.1:0"}, true, "Press Ctrl+C to quit.")
	r.link(t)
}

func TestRunExported(t *testing.T) {
	var out strings.Builder
	if err := Run(t.Context(), edition.Free(), []string{"-version"}, &out, io.Discard); err != nil || !strings.HasPrefix(out.String(), "burrowscope Free ") {
		t.Errorf("Run -version: %q, %v", out.String(), err)
	}
}

// withArgs runs Main with os.Args and returns its exit code and stdout
// and stderr.
func withArgs(t *testing.T, ed edition.Edition, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	dir := t.TempDir()
	outF, err := os.Create(filepath.Join(dir, "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	errF, err := os.Create(filepath.Join(dir, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	oldArgs, oldOut, oldErr := os.Args, os.Stdout, os.Stderr
	os.Args, os.Stdout, os.Stderr = append([]string{"burrowscope"}, args...), outF, errF
	code = Main(ed)
	os.Args, os.Stdout, os.Stderr = oldArgs, oldOut, oldErr
	_ = outF.Close()
	_ = errF.Close()
	o, _ := os.ReadFile(outF.Name())
	e, _ := os.ReadFile(errF.Name())
	return code, string(o), string(e)
}

func TestMainExitCodes(t *testing.T) {
	fakeBrowser(t, nil)
	if code, out, _ := withArgs(t, edition.Free(), "-version"); code != 0 || !strings.HasPrefix(out, "burrowscope Free ") {
		t.Errorf("-version: exit %d, %q", code, out)
	}
	code, _, errOut := withArgs(t, edition.Free(), "-addr", "0.0.0.0:7600")
	if code != 1 || !strings.HasPrefix(errOut, "burrowscope: -addr must be 127.0.0.1") {
		t.Errorf("-addr 0.0.0.0: exit %d, stderr %q", code, errOut)
	}
	ext := &commandExt{}
	if code, _, _ := withArgs(t, edition.Edition{Name: "Test", Ext: ext}, "scan", "-x"); code != 3 || len(ext.ran) != 1 || ext.ran[0] != "-x" {
		t.Errorf("command: exit %d, args %v", code, ext.ran)
	}
}

// The theme and Recent are kept in the config folder in local mode; in a
// container, or without a config folder, the browser keeps them.
func TestOpenPrefs(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("XDG_CONFIG_HOME decides the config folder on Linux only")
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	if s := openPrefs(false, log); s == nil || s.Path() != filepath.Join(dir, "burrowscope", "prefs.json") {
		t.Errorf("local mode: %+v", s)
	}
	if s := openPrefs(true, log); s != nil {
		t.Errorf("container: %s", s.Path())
	}
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "")
	if s := openPrefs(false, log); s != nil {
		t.Errorf("no config folder: %s", s.Path())
	}
}
