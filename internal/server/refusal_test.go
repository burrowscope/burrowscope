// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/vmware/govmomi/simulator"

	"github.com/burrowscope/burrowscope/edition"
	"github.com/burrowscope/burrowscope/internal/logbuf"
	"github.com/burrowscope/burrowscope/internal/vsphere"
	"github.com/burrowscope/burrowscope/inventory"
)

func wantError(t *testing.T, w *httptest.ResponseRecorder, code int, msg string) {
	t.Helper()
	var body struct{ Error string }
	if w.Code != code || json.Unmarshal(w.Body.Bytes(), &body) != nil || !strings.Contains(body.Error, msg) {
		t.Errorf("got %d %s, want %d with error containing %q", w.Code, w.Body.String(), code, msg)
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("error Content-Type = %q", ct)
	}
	if w.Header().Get("Content-Disposition") != "" {
		t.Error("an error was sent as a download")
	}
}

// With no scan loaded, every data endpoint answers 409 and sends no data.
func TestDataEndpointsNeedAScan(t *testing.T) {
	s := newTestServer(t)
	for _, p := range []string{
		"/api/overview", "/api/views", "/api/views/vms", "/api/views/vms/rows/0?rev=0",
		"/api/export/csv/vms", "/api/export/xlsx", "/api/export/json",
	} {
		t.Run(p, func(t *testing.T) { wantError(t, do(t, s, req{path: p}), http.StatusConflict, "no scan loaded") })
	}
	wantError(t, do(t, s, req{method: http.MethodPost, path: "/api/refresh"}), http.StatusConflict, "only a live connection")
}

func TestUnknownViewsAndRows(t *testing.T) {
	s := newTestServer(t)
	s.LoadDemo()

	if w := do(t, s, req{path: "/api/overview"}); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"kpis"`) {
		t.Errorf("overview: %d %s", w.Code, w.Body.String())
	}
	wantError(t, do(t, s, req{path: "/api/views/nope"}), http.StatusNotFound, "no such view")
	wantError(t, do(t, s, req{path: "/api/export/csv/nope"}), http.StatusNotFound, "no such view")

	var v struct{ Rev uint64 }
	if err := json.Unmarshal(do(t, s, req{path: "/api/views/vms"}).Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	rev := strconv.FormatUint(v.Rev, 10)
	if w := do(t, s, req{path: "/api/views/vms/rows/0?rev=" + rev}); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"detail"`) {
		t.Errorf("row 0: %d %s", w.Code, w.Body.String())
	}
	// Row numbers belong to one revision: a stale or missing rev is 412.
	for _, q := range []string{"", "?rev=", "?rev=" + strconv.FormatUint(v.Rev+1, 10)} {
		wantError(t, do(t, s, req{path: "/api/views/vms/rows/0" + q}), http.StatusPreconditionFailed, "has changed")
	}
	for _, n := range []string{"-1", "99999", "x", "1e3"} {
		wantError(t, do(t, s, req{path: "/api/views/vms/rows/" + n + "?rev=" + rev}), http.StatusNotFound, "no such row")
	}
	wantError(t, do(t, s, req{path: "/api/views/nope/rows/0?rev=" + rev}), http.StatusNotFound, "no such row")

	// Loading another scan changes the revision.
	s.LoadDemo()
	wantError(t, do(t, s, req{path: "/api/views/vms/rows/0?rev=" + rev}), http.StatusPreconditionFailed, "has changed")
}

// A second scan while one runs is refused before anything is contacted.
func TestConnectRefusedWhileScanning(t *testing.T) {
	s := newTestServer(t)
	s.busy.Store(true)
	defer s.busy.Store(false)
	body := `{"server":"192.0.2.1","username":"user","password":"pass"}`
	wantError(t, do(t, s, req{method: http.MethodPost, path: "/api/connect", body: body}), http.StatusConflict, "already running")
	for _, p := range []string{"/api/demo", "/api/disconnect"} {
		wantError(t, do(t, s, req{method: http.MethodPost, path: p}), http.StatusConflict, "a scan is running")
	}
}

// Saved scans are untrusted: malformed or oversized bodies are refused and
// leave the loaded scan alone.
func TestImportRefusesBadBodies(t *testing.T) {
	if maxImportBody != inventory.MaxScanBytes {
		t.Errorf("import limit %d, want inventory.MaxScanBytes", maxImportBody)
	}
	s := newTestServer(t)
	// One value larger than any real one is refused while it is read.
	huge := `{"schemaVersion":1,"source":{"server":"` + strings.Repeat("a", 17<<20) + `"}}`
	wantError(t, do(t, s, req{method: http.MethodPost, path: "/api/import", body: huge}), http.StatusRequestEntityTooLarge, "larger than BurrowScope supports")

	defer func(n int64) { maxImportBody = n }(maxImportBody)
	maxImportBody = 1 << 20
	for _, c := range []struct {
		name, body string
		code       int
		msg        string
	}{
		{"not JSON", "{", http.StatusBadRequest, "invalid JSON"},
		{"wrong type", `{"vms":"lots"}`, http.StatusBadRequest, "invalid JSON"},
		{"no schema", `{}`, http.StatusBadRequest, ""},
		// Over the byte cap (lowered here to 1 MiB): ~12,000 small VMs.
		{"too large", `{"schemaVersion":1,"vms":[` + strings.Repeat(`{"name":"`+strings.Repeat("v", 80)+`"},`, 12_000) + `{}]}`, http.StatusRequestEntityTooLarge, "too large"},
		// Refused while decoding (inventory.Decode), before it takes gigabytes.
		{"too many VMs", `{"schemaVersion":1,"vms":[{}` + strings.Repeat(`,{}`, 1_000_000) + `]}`, http.StatusRequestEntityTooLarge, "larger than BurrowScope supports"},
	} {
		t.Run(c.name, func(t *testing.T) {
			wantError(t, do(t, s, req{method: http.MethodPost, path: "/api/import", body: c.body}), c.code, c.msg)
			if w := do(t, s, req{path: "/api/state"}); strings.Contains(w.Body.String(), `"loaded":true`) {
				t.Error("a refused scan was loaded")
			}
		})
	}
}

func TestFriendlyError(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("x: %w", context.DeadlineExceeded), "took too long"},
		{context.Canceled, "was cancelled"},
		{fmt.Errorf("dial: %w", &net.DNSError{Name: "vc.example", Err: "no such host"}), "Could not find that server name: vc.example"},
		{errors.New("plain"), "plain"},
	} {
		if got := friendlyError(c.err); !strings.Contains(got, c.want) {
			t.Errorf("friendlyError(%v) = %q, want %q", c.err, got, c.want)
		}
	}
}

func TestWriteConnectError(t *testing.T) {
	s := newTestServer(t)
	w := httptest.NewRecorder()
	s.writeConnectError(w, fmt.Errorf("open: %w", edition.InputError{Err: errors.New("bad address")}))
	wantError(t, w, http.StatusBadRequest, "bad address")

	// A certificate that changed since it was pinned gets a sterner
	// warning than one never seen.
	w = httptest.NewRecorder()
	s.writeConnectError(w, &vsphere.UntrustedCertError{Host: "vc", Fingerprint: "AB", Changed: true, NotAfter: time.Unix(0, 0)})
	var resp untrustedCertResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); w.Code != http.StatusBadGateway || err != nil ||
		!resp.Certificate.Changed || !resp.Certificate.Expired || !strings.Contains(resp.Error, "intercepting") {
		t.Errorf("changed cert: %d %s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	s.writeConnectError(w, context.DeadlineExceeded)
	wantError(t, w, http.StatusBadGateway, "took too long")
}

func TestFileNameIsBounded(t *testing.T) {
	inv := &inventory.Inventory{Source: inventory.Source{Server: strings.Repeat("v", 100) + `"; x=/..\`}}
	got := fileName(inv, "vms", "csv")
	if want := "burrowscope-" + strings.Repeat("v", 64) + "-vms-00010101-0000.csv"; got != want {
		t.Errorf("fileName = %q, want %q", got, want)
	}
	inv.Source.Server = `a"b/c\d e`
	if got := fileName(inv, "x", "csv"); got != "burrowscope-a_b_c_d_e-x-00010101-0000.csv" {
		t.Errorf("fileName = %q", got)
	}
}

func TestLogsAndQuitWhenNotConfigured(t *testing.T) {
	s := newTestServer(t) // no log buffer, no OnQuit
	if w := do(t, s, req{path: "/api/logs?after=0"}); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"entries":[]`) {
		t.Errorf("logs: %d %s", w.Code, w.Body.String())
	}
	wantError(t, do(t, s, req{method: http.MethodPost, path: "/api/quit"}), http.StatusNotImplemented, "not available")
}

// handleQuit flushes the 202 so the page learns of it before the process
// goes. Called directly here: through Handler() the access log's
// statusRecorder hides http.Flusher (see the coverage notes in the report).
func TestQuitFlushes(t *testing.T) {
	quit := make(chan struct{})
	s := New(Config{Port: testPort, Token: testToken, Static: fstest.MapFS{}, Log: slog.New(slog.DiscardHandler), OnQuit: func() { close(quit) }})
	w := httptest.NewRecorder()
	s.handleQuit(w, httptest.NewRequest(http.MethodPost, "/api/quit", nil))
	if w.Code != http.StatusAccepted || !w.Flushed {
		t.Errorf("quit: %d flushed=%v", w.Code, w.Flushed)
	}
	select {
	case <-quit:
	case <-time.After(2 * time.Second):
		t.Fatal("OnQuit not called")
	}
}

// The 202 reaches the page before BurrowScope quits, also through the
// access log every request goes through (it wraps the ResponseWriter).
func TestQuitFlushesThroughTheAccessLog(t *testing.T) {
	quit := make(chan struct{})
	s := New(Config{Port: testPort, Token: testToken, Static: fstest.MapFS{}, Log: slog.New(slog.DiscardHandler), OnQuit: func() { close(quit) }})
	w := httptest.NewRecorder()
	accessLog(slog.New(slog.DiscardHandler), http.HandlerFunc(s.handleQuit)).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/quit", nil))
	if w.Code != http.StatusAccepted || !w.Flushed {
		t.Errorf("quit: %d flushed=%v", w.Code, w.Flushed)
	}
	<-quit
}

// hostExt exercises the read-side of edition.Host.
type hostExt struct{ fakeExt }

func (e *hostExt) Routes(mux *http.ServeMux, h edition.Host) {
	mux.HandleFunc("GET /api/ext/info", func(w http.ResponseWriter, _ *http.Request) {
		h.Log().Info("ext info")
		inv := h.Inventory()
		if inv == nil {
			h.WriteJSON(w, http.StatusOK, map[string]any{"loaded": false})
			return
		}
		h.WriteJSON(w, http.StatusTeapot, map[string]any{"loaded": true, "vms": len(inv.VMs)})
	})
}

func TestHostReadsForTheEdition(t *testing.T) {
	s := newExtServer(t, &hostExt{})
	if w := do(t, s, req{path: "/api/ext/info"}); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"loaded":false`) {
		t.Errorf("before a scan: %d %s", w.Code, w.Body.String())
	}
	s.LoadDemo()
	if w := do(t, s, req{path: "/api/ext/info"}); w.Code != http.StatusTeapot || !strings.Contains(w.Body.String(), `"loaded":true`) {
		t.Errorf("after a scan: %d %s", w.Code, w.Body.String())
	}
	// The edition's routes sit behind the same token guard.
	if w := do(t, s, req{path: "/api/ext/info", noAuth: true}); w.Code != http.StatusUnauthorized {
		t.Errorf("edition route without a token: %d", w.Code)
	}
}

// startSim starts a vCenter simulator and returns a connected session to
// it, plus the simulator to stop.
func startSim(t *testing.T) (*vsphere.Session, *simulator.Server) {
	t.Helper()
	model := simulator.VPX()
	t.Cleanup(model.Remove)
	if err := model.Create(); err != nil {
		t.Fatal(err)
	}
	model.Service.TLS = new(tls.Config)
	vc := model.Service.NewServer()
	t.Cleanup(vc.Close)
	fp := vsphere.Fingerprint(vc.Certificate())
	sess, err := vsphere.Connect(t.Context(), vsphere.Credentials{Server: vc.URL.Host, Username: "user", Password: "pass", Fingerprint: fp})
	if err != nil {
		t.Fatal(err)
	}
	return sess, vc
}

// loggedIn reports whether sess can still read from the vCenter.
func loggedIn(t *testing.T, sess *vsphere.Session) bool {
	t.Helper()
	_, _, err := sess.Collect(t.Context(), slog.New(slog.DiscardHandler))
	return err == nil
}

// A scan that fails part way (here: the vCenter went away) is a 502 with
// the reason, and the server stays usable.
func TestRefreshFailsWhenVCenterGoes(t *testing.T) {
	sess, vc := startSim(t)
	s := newTestServer(t)
	s.load(&inventory.Inventory{Source: inventory.Source{Server: "vc"}}, sess)
	vc.Close()

	w := do(t, s, req{method: http.MethodPost, path: "/api/refresh"})
	if w.Code != http.StatusBadGateway {
		t.Fatalf("refresh: %d %s", w.Code, w.Body.String())
	}
	if s.busy.Load() {
		t.Error("still busy after a failed scan")
	}
	// Logging out of the dead session fails; Close reports it and goes on.
	s.Close(t.Context())
	if _, cur := s.current(); cur != nil {
		t.Error("Close kept the session")
	}
}

// A scan that finishes after Shutdown must not keep its vCenter session.
func TestLoadAfterShutdownLogsOut(t *testing.T) {
	sess, _ := startSim(t)
	s := newTestServer(t)
	s.Shutdown(t.Context())
	s.load(&inventory.Inventory{}, sess)
	if inv, cur := s.current(); inv != nil || cur != nil {
		t.Errorf("loaded after shutdown: %v %v", inv, cur)
	}
	if loggedIn(t, sess) {
		t.Error("the session was still logged in")
	}
}

// Replacing a live scan logs out of the replaced session.
func TestReplacingALiveScanLogsOut(t *testing.T) {
	sess, _ := startSim(t)
	s := newTestServer(t)
	s.load(&inventory.Inventory{}, sess)
	s.LoadDemo()
	if _, cur := s.current(); cur != nil {
		t.Fatal("the demo kept the live session")
	}
	for range 100 {
		if !loggedIn(t, sess) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("the replaced session was never logged out")
}

// A file scan for an inventory that has been replaced is never started.
func TestStartFileScanForAReplacedScan(t *testing.T) {
	s := newTestServer(t)
	s.LoadDemo()
	s.startFileScan(nil, &inventory.Inventory{}) // nil: must return before using it
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.pending != nil || s.stopFiles != nil {
		t.Error("started a file scan for a scan that is not loaded")
	}
}

// brokenWriter is a client that went away: every write fails.
type brokenWriter struct{ h http.Header }

func (b *brokenWriter) Header() http.Header       { return b.h }
func (b *brokenWriter) WriteHeader(int)           {}
func (b *brokenWriter) Write([]byte) (int, error) { return 0, errors.New("connection reset") }

// An export to a client that went away is logged, not fatal.
func TestExportToAGoneClientIsLogged(t *testing.T) {
	logs := logbuf.New()
	s := New(Config{Port: testPort, Token: testToken, Static: fstest.MapFS{}, Log: slog.New(logs.Handler(slog.DiscardHandler)),
		Now: func() time.Time { return time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC) }})
	s.LoadDemo()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /csv/{id}", s.handleExportCSV)
	mux.HandleFunc("GET /xlsx", s.handleExportXLSX)
	mux.HandleFunc("GET /json", s.handleExportJSON)
	for _, p := range []string{"/csv/vms", "/xlsx", "/json"} {
		mux.ServeHTTP(&brokenWriter{h: http.Header{}}, httptest.NewRequest(http.MethodGet, p, nil))
	}
	got, _ := logs.Since(0, 100)
	var msgs []string
	for _, e := range got {
		msgs = append(msgs, e.Msg)
	}
	if all := strings.Join(msgs, ","); all != "csv export,xlsx export,json export" {
		t.Errorf("logged %q", all)
	}
}
