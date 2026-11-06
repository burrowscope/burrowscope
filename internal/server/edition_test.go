// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"encoding/json"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/burrowscope/burrowscope/edition"
	"github.com/burrowscope/burrowscope/inventory"
	"github.com/burrowscope/burrowscope/report"
)

// fakeExt is a minimal edition extension: POST /api/ext/mark sets a label
// (from a scan file's server name) that Augment adds as an extra view.
type fakeExt struct {
	mu     sync.Mutex
	label  string
	resets int
}

func (e *fakeExt) Routes(mux *http.ServeMux, h edition.Host) {
	// load opens a scan from the request as the loaded one (as a history
	// feature would from disk).
	mux.HandleFunc("POST /api/ext/load", func(w http.ResponseWriter, r *http.Request) {
		if !h.NotBusy(w) {
			return
		}
		inv, ok := h.DecodeScan(w, r)
		if !ok {
			return
		}
		if err := h.Load(inv); err != nil {
			h.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		h.WriteState(w, r)
	})
	mux.HandleFunc("POST /api/ext/mark", func(w http.ResponseWriter, r *http.Request) {
		if !h.NotBusy(w) {
			return
		}
		inv, ok := h.DecodeScan(w, r)
		if !ok {
			return
		}
		e.mu.Lock()
		e.label = inv.Source.Server
		e.mu.Unlock()
		if !h.Rebuild() {
			h.WriteError(w, http.StatusConflict, "no scan")
			return
		}
		h.WriteState(w, r)
	})
}

func (e *fakeExt) Augment(rep *report.Report, _ *inventory.Inventory) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.label != "" {
		rep.AddView(report.View{ID: "marked", Group: "Extra", Label: e.label, Collected: true,
			Rows: []report.Row{report.NewRow(report.Sections(report.Section{Title: "Mark", Fields: report.Fields("Label", e.label)}), report.Text(e.label))}})
	}
}

func (e *fakeExt) State() any {
	e.mu.Lock()
	defer e.mu.Unlock()
	return map[string]string{"label": e.label}
}

func (e *fakeExt) Reset() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.label, e.resets = "", e.resets+1
}

func (e *fakeExt) Assets() fs.FS {
	return fstest.MapFS{"x.js": {Data: []byte("export {};")}}
}

func (e *fakeExt) Scripts() []string { return []string{"x.js"} }

func newExtServer(t *testing.T, ext edition.Extension) *Server {
	t.Helper()
	return New(Config{
		Port: testPort, Token: testToken,
		Static:  fstest.MapFS{"index.html": {Data: []byte("<!doctype html><title>t</title>")}},
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:     func() time.Time { return time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC) },
		Edition: edition.Edition{Name: "Test", Ext: ext},
	})
}

func TestFreeEditionState(t *testing.T) {
	s := New(Config{Port: testPort, Token: testToken, Static: fstest.MapFS{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Edition: edition.Free()})
	w := do(t, s, req{path: "/api/state"})
	var st struct {
		Edition struct {
			Name    string   `json:"name"`
			Scripts []string `json:"scripts"`
		} `json:"edition"`
		Ext any `json:"ext"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil || st.Edition.Name != "Free" || st.Edition.Scripts != nil || st.Ext != nil {
		t.Errorf("free state = %s", w.Body.String())
	}
	if w := do(t, s, req{path: "/ext/x.js"}); w.Code != http.StatusNotFound {
		t.Errorf("free edition serves /ext/: %d", w.Code)
	}
	for _, p := range []string{"/api/compare", "/api/ext/mark"} {
		if w := do(t, s, req{method: http.MethodPost, path: p, body: `{}`}); w.Code != http.StatusNotFound {
			t.Errorf("free edition %s: %d, want 404", p, w.Code)
		}
	}
}

func TestExtensionHooks(t *testing.T) {
	ext := &fakeExt{}
	s := newExtServer(t, ext)

	// State lists the edition's scripts and the extension's state.
	w := do(t, s, req{path: "/api/state"})
	if !strings.Contains(w.Body.String(), `"scripts":["/ext/x.js"]`) || !strings.Contains(w.Body.String(), `"ext":{"label":""}`) {
		t.Errorf("state = %s", w.Body.String())
	}
	// Assets need no token (like the app's own files), are GET-only and
	// carry the security headers.
	w = do(t, s, req{path: "/ext/x.js", noAuth: true})
	if w.Code != http.StatusOK || w.Header().Get("Content-Security-Policy") == "" {
		t.Errorf("asset: %d, CSP %q", w.Code, w.Header().Get("Content-Security-Policy"))
	}
	if w := do(t, s, req{method: http.MethodPost, path: "/ext/x.js"}); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST asset: %d", w.Code)
	}

	// Extension routes sit behind the token and Origin guards.
	scan := `{"schemaVersion":` + itoa(inventory.SchemaVersion) + `,"source":{"server":"marked-vc"}}`
	if w := do(t, s, req{method: http.MethodPost, path: "/api/ext/mark", body: scan, noAuth: true}); w.Code != http.StatusUnauthorized {
		t.Errorf("ext route without token: %d", w.Code)
	}
	if w := do(t, s, req{method: http.MethodPost, path: "/api/ext/mark", body: scan, headers: map[string]string{"Origin": "http://evil.example"}}); w.Code != http.StatusForbidden {
		t.Errorf("ext route cross-origin: %d", w.Code)
	}
	if w := do(t, s, req{method: http.MethodPost, path: "/api/ext/mark", body: scan}); w.Code != http.StatusConflict {
		t.Errorf("rebuild with nothing loaded: %d, want 409", w.Code)
	}

	// The host's DecodeScan applies the import checks.
	do(t, s, req{method: http.MethodPost, path: "/api/demo"})
	if w := do(t, s, req{method: http.MethodPost, path: "/api/ext/mark", body: `{"schemaVersion":7}`}); w.Code != http.StatusBadRequest {
		t.Errorf("wrong schema: %d, want 400", w.Code)
	}
	big := `{"schemaVersion":1,"clusters":[` + strings.TrimSuffix(strings.Repeat(`{},`, inventory.MaxClusters+1), ",") + `]}`
	if w := do(t, s, req{method: http.MethodPost, path: "/api/ext/mark", body: big}); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized scan: %d, want 413", w.Code)
	}

	// Rebuild runs Augment: the extra view appears, with its row detail.
	before := s.rev
	if w := do(t, s, req{method: http.MethodPost, path: "/api/ext/mark", body: scan}); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"label":"marked-vc"`) {
		t.Fatalf("mark: %d %s", w.Code, w.Body.String())
	}
	if s.rev == before {
		t.Error("rebuild did not bump the report revision")
	}
	if w := do(t, s, req{path: "/api/views"}); !strings.Contains(w.Body.String(), `"id":"marked"`) {
		t.Errorf("views lack the extension's view: %s", w.Body.String())
	}
	w = do(t, s, req{path: "/api/views/marked/rows/0?rev=" + itoa(int(s.rev))})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "marked-vc") {
		t.Errorf("row detail: %d %s", w.Code, w.Body.String())
	}

	// Augment runs again for every new scan.
	do(t, s, req{method: http.MethodPost, path: "/api/demo"})
	if w := do(t, s, req{path: "/api/views/marked"}); w.Code != http.StatusOK {
		t.Errorf("view lost after a new scan: %d", w.Code)
	}

	// Busy scans block the extension's changes too.
	s.busy.Store(true)
	if w := do(t, s, req{method: http.MethodPost, path: "/api/ext/mark", body: scan}); w.Code != http.StatusConflict {
		t.Errorf("mark while scanning: %d, want 409", w.Code)
	}
	s.busy.Store(false)

	// Load replaces the loaded scan and runs Augment on it.
	w = do(t, s, req{method: http.MethodPost, path: "/api/ext/load", body: `{"schemaVersion":` + itoa(inventory.SchemaVersion) + `,"source":{"server":"from-disk","kind":"imported"}}`})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"server":"from-disk"`) || !strings.Contains(w.Body.String(), `"loaded":true`) {
		t.Errorf("load: %d %s", w.Code, w.Body.String())
	}
	if w := do(t, s, req{path: "/api/views/marked"}); w.Code != http.StatusOK {
		t.Errorf("Augment did not run for a loaded scan: %d", w.Code)
	}
	// Load applies inventory.Check, so an extension can't load a scan
	// over the limits (here: one from a newer schema).
	if w := do(t, s, req{method: http.MethodPost, path: "/api/ext/load", body: `{"schemaVersion":1}`}); w.Code != http.StatusOK {
		t.Fatalf("load: %d", w.Code)
	}
	s.mu.Lock()
	s.inv.SchemaVersion = 99 // what DecodeScan would have refused, as if from disk
	inv := s.inv
	s.mu.Unlock()
	if err := (host{s}).Load(inv); err == nil {
		t.Error("Load accepted a scan that fails Check")
	}

	// Closing the scan resets the extension.
	do(t, s, req{method: http.MethodPost, path: "/api/disconnect"})
	if ext.resets != 1 || ext.label != "" {
		t.Errorf("after disconnect: resets %d, label %q", ext.resets, ext.label)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }
