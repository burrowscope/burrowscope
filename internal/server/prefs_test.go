// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/burrowscope/burrowscope/internal/prefs"
	"github.com/burrowscope/burrowscope/internal/update"
	"github.com/burrowscope/burrowscope/web"
)

const testIndex = `<!doctype html><html lang="en"><head><title>t</title></head></html>`

func newPrefsServer(t *testing.T) (*Server, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "burrowscope", "prefs.json")
	return New(Config{
		Port: testPort, Token: testToken, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Static: fstest.MapFS{"index.html": {Data: []byte(testIndex)}},
		Prefs:  prefs.Open(path),
	}), path
}

func statePrefs(t *testing.T, s *Server) *prefs.Prefs {
	t.Helper()
	var st struct{ Prefs *prefs.Prefs }
	if err := json.Unmarshal(do(t, s, req{path: "/api/state"}).Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	return st.Prefs
}

func TestPrefsAreSavedAndShown(t *testing.T) {
	s, path := newPrefsServer(t)
	if p := statePrefs(t, s); p == nil || p.Theme != "system" || p.Recent == nil || len(p.Recent) != 0 {
		t.Fatalf("state prefs before any: %+v", p)
	}
	if w := do(t, s, req{method: http.MethodPost, path: "/api/prefs", body: `{"theme":"dark"}`}); w.Code != http.StatusOK {
		t.Fatalf("set theme: %d %s", w.Code, w.Body.String())
	}
	body := `{"recent":[{"server":"vc.example.com","username":"admin@vsphere.local"},{"server":"10.0.0.1:8443","username":"root"}]}`
	if w := do(t, s, req{method: http.MethodPost, path: "/api/prefs", body: body}); w.Code != http.StatusOK {
		t.Fatalf("set recent: %d %s", w.Code, w.Body.String())
	}
	// Each field is changed on its own: the theme is kept.
	p := statePrefs(t, s)
	if p == nil || p.Theme != "dark" || len(p.Recent) != 2 || p.Recent[1].Server != "10.0.0.1:8443" {
		t.Errorf("state prefs: %+v", p)
	}
	w := do(t, s, req{path: "/api/prefs"})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"theme":"dark"`) {
		t.Errorf("GET /api/prefs: %d %s", w.Code, w.Body.String())
	}
	// The next run (a new server on the same file) has them.
	again := New(Config{Port: testPort, Token: testToken, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Static: fstest.MapFS{"index.html": {Data: []byte(testIndex)}}, Prefs: prefs.Open(path)})
	if p := statePrefs(t, again); p == nil || p.Theme != "dark" || len(p.Recent) != 2 {
		t.Errorf("next run: %+v", p)
	}
}

func TestPrefsNeedTheTokenAndTheOrigin(t *testing.T) {
	s, path := newPrefsServer(t)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		body := ""
		if method == http.MethodPost {
			body = `{"theme":"dark"}`
		}
		if w := do(t, s, req{method: method, path: "/api/prefs", body: body, noAuth: true}); w.Code != http.StatusUnauthorized {
			t.Errorf("%s without a token: %d, want 401", method, w.Code)
		}
		if w := do(t, s, req{method: method, path: "/api/prefs", body: body, headers: map[string]string{"Origin": "http://127.0.0.1:8080"}}); w.Code != http.StatusForbidden {
			t.Errorf("%s from another origin: %d, want 403", method, w.Code)
		}
		if w := do(t, s, req{method: method, path: "/api/prefs", body: body, headers: map[string]string{"Sec-Fetch-Site": "same-site"}}); w.Code != http.StatusForbidden {
			t.Errorf("%s same-site: %d, want 403", method, w.Code)
		}
	}
	if w := do(t, s, req{method: http.MethodPost, path: "/api/prefs", body: `{"theme":"dark"}`, headers: map[string]string{"Content-Type": "text/plain"}}); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain body: %d, want 415", w.Code)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("a refused request saved preferences")
	}
}

func TestPrefsAreValidated(t *testing.T) {
	s, path := newPrefsServer(t)
	entry := `{"server":"vc.example.com","username":"u"}`
	for name, body := range map[string]string{
		"unknown theme":         `{"theme":"purple"}`,
		"theme not a string":    `{"theme":1}`,
		"empty theme":           `{"theme":""}`,
		"six entries":           `{"recent":[` + strings.Repeat(entry+",", 5) + entry + `]}`,
		"long server":           `{"recent":[{"server":"` + strings.Repeat("a.", 140) + `com","username":"u"}]}`,
		"server with a path":    `{"recent":[{"server":"vc.example.com/x","username":"u"}]}`,
		"server with a scheme":  `{"recent":[{"server":"https://vc.example.com","username":"u"}]}`,
		"odd server":            `{"recent":[{"server":"<img src=x>","username":"u"}]}`,
		"no username":           `{"recent":[{"server":"vc.example.com","username":""}]}`,
		"long username":         `{"recent":[{"server":"vc.example.com","username":"` + strings.Repeat("u", 257) + `"}]}`,
		"control character":     `{"recent":[{"server":"vc.example.com","username":"a\u001bb"}]}`,
		"a password":            `{"recent":[{"server":"vc.example.com","username":"u","password":"pw"}]}`,
		"a fingerprint":         `{"recent":[{"server":"vc.example.com","username":"u","fingerprint":"AB:CD"}]}`,
		"another field":         `{"theme":"dark","password":"pw"}`,
		"not an object":         `["dark"]`,
		"too large":             `{"theme":"dark"` + strings.Repeat(" ", maxPrefsBody) + `}`,
		"update check a string": `{"updateCheck":"yes"}`,
		"update result set":     `{"updateLatest":"v9.9.9"}`,
	} {
		if w := do(t, s, req{method: http.MethodPost, path: "/api/prefs", body: body}); w.Code < 400 || w.Code >= 500 {
			t.Errorf("%s: %d %s, want a 4xx", name, w.Code, w.Body.String())
		}
	}
	if _, err := os.Stat(path); err == nil {
		b, _ := os.ReadFile(path)
		t.Errorf("refused requests saved preferences: %s", b)
	}
}

// The saved theme is in the page itself, as attributes on <html> (no
// inline script or style), so the first paint already has it.
func TestPageCarriesTheSavedTheme(t *testing.T) {
	s, _ := newPrefsServer(t)
	page := func() string {
		w := do(t, s, req{path: "/", noAuth: true})
		if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("GET /: %d %q", w.Code, w.Header().Get("Content-Type"))
		}
		if w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self'") {
			t.Errorf("GET /: headers %v", w.Header())
		}
		return w.Body.String()
	}
	if got := page(); !strings.Contains(got, `<html lang="en" data-prefs="server">`) {
		t.Errorf("no theme saved: %s", got)
	}
	do(t, s, req{method: http.MethodPost, path: "/api/prefs", body: `{"theme":"dark"}`})
	if got := page(); !strings.Contains(got, `<html lang="en" data-prefs="server" data-theme="dark">`) {
		t.Errorf("dark saved: %s", got)
	}
	// The Recent list is never in the page, which needs no token.
	do(t, s, req{method: http.MethodPost, path: "/api/prefs", body: `{"recent":[{"server":"vc.example.com","username":"secretuser"}]}`})
	if got := page(); strings.Contains(got, "secretuser") || strings.Contains(got, "vc.example.com") {
		t.Errorf("page shows Recent: %s", got)
	}
	// Without a store the page is the file as it is.
	if got := do(t, newTestServer(t), req{path: "/", noAuth: true}).Body.String(); strings.Contains(got, "data-") {
		t.Errorf("page without a store: %s", got)
	}
}

// Without a store (a container, no config folder) the browser keeps them.
func TestNoPrefsWithoutAStore(t *testing.T) {
	s := newTestServer(t)
	if p := statePrefs(t, s); p != nil {
		t.Errorf("state has prefs: %+v", p)
	}
	if w := do(t, s, req{method: http.MethodPost, path: "/api/prefs", body: `{"theme":"dark"}`}); w.Code != http.StatusNotFound {
		t.Errorf("POST /api/prefs: %d, want 404", w.Code)
	}
}

// Network mode never keeps one Recent list for everyone signed in: it
// would show one user's servers and usernames to the others.
func TestNetworkModeKeepsNoPrefs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "prefs.json")
	n := newNetServer(t, func(c *Config) {
		c.Prefs, c.Static = prefs.Open(path), fstest.MapFS{"index.html": {Data: []byte(testIndex)}}
	})
	alice, bob := n.login(t, "alice"), n.login(t, "bob")
	w := n.call(http.MethodPost, "/api/prefs", `{"recent":[{"server":"vc.example.com","username":"alice"}]}`, alice)
	if w.Code != http.StatusNotFound {
		t.Errorf("POST /api/prefs: %d, want 404", w.Code)
	}
	if w := n.call(http.MethodGet, "/api/state", "", bob); strings.Contains(w.Body.String(), "prefs") {
		t.Errorf("state: %s", w.Body.String())
	}
	if w := n.call(http.MethodGet, "/", "", ""); strings.Contains(w.Body.String(), "data-prefs") {
		t.Errorf("page: %s", w.Body.String())
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("network mode wrote the prefs file")
	}
}

// The app's own page has the <html> tag the theme is put on: if it
// changed, the theme would flash and the page would read localStorage.
func TestRealPageCarriesTheTheme(t *testing.T) {
	s := New(Config{Port: testPort, Token: testToken, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Static: web.Static(), Prefs: prefs.Open(filepath.Join(t.TempDir(), "prefs.json"))})
	do(t, s, req{method: http.MethodPost, path: "/api/prefs", body: `{"theme":"light"}`})
	if got := do(t, s, req{path: "/", noAuth: true}).Body.String(); !strings.Contains(got, ` data-prefs="server" data-theme="light">`) {
		t.Errorf("page: %s", got)
	}
}

// The weekly update check is turned on and off through the preferences;
// the state shows it, and only its on/off can be set from the page.
func TestUpdateCheckIsSetThroughThePrefs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "burrowscope", "prefs.json")
	checker := update.New(update.Options{Edition: "free", Current: "dev", Settable: true})
	s := New(Config{
		Port: testPort, Token: testToken, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Static: fstest.MapFS{"index.html": {Data: []byte(testIndex)}},
		Prefs:  prefs.Open(path), Update: checker,
	})
	status := func() update.Status {
		var st struct{ Update *update.Status }
		if err := json.Unmarshal(do(t, s, req{path: "/api/state"}).Body.Bytes(), &st); err != nil || st.Update == nil {
			t.Fatalf("state: %v %+v", err, st)
		}
		return *st.Update
	}
	if st := status(); st.Enabled || !st.Settable || st.Current != "dev" || st.Newer {
		t.Fatalf("before: %+v", st)
	}
	if w := do(t, s, req{method: http.MethodPost, path: "/api/prefs", body: `{"updateCheck":true}`}); w.Code != http.StatusOK {
		t.Fatalf("turn on: %d %s", w.Code, w.Body.String())
	}
	if st := status(); !st.Enabled {
		t.Errorf("not on: %+v", st)
	}
	if p := statePrefs(t, s); p == nil || !p.UpdateCheck {
		t.Errorf("not saved: %+v", p)
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), `"updateCheck": true`) {
		t.Errorf("prefs file: %s", b)
	}
	if w := do(t, s, req{method: http.MethodPost, path: "/api/prefs", body: `{"updateCheck":false}`}); w.Code != http.StatusOK || status().Enabled {
		t.Errorf("turn off: %d %+v", w.Code, status())
	}
}

func TestNoUpdateStatusWithoutAChecker(t *testing.T) {
	s, _ := newPrefsServer(t)
	if b := do(t, s, req{path: "/api/state"}).Body.String(); strings.Contains(b, `"update"`) {
		t.Errorf("state has an update status: %s", b)
	}
}
