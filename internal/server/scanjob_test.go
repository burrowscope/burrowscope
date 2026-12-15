// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vmware/govmomi/simulator"

	"github.com/burrowscope/burrowscope/edition"
	"github.com/burrowscope/burrowscope/internal/vsphere"
	"github.com/burrowscope/burrowscope/inventory"
)

// slowSim is a vCenter simulator whose every property read takes 150 ms,
// so a scan takes over a second. It returns the connect request body.
func slowSim(t *testing.T) string {
	t.Helper()
	model := simulator.VPX()
	t.Cleanup(model.Remove)
	if err := model.Create(); err != nil {
		t.Fatal(err)
	}
	model.DelayConfig.MethodDelay = map[string]int{"RetrievePropertiesEx": 150}
	model.Service.TLS = new(tls.Config)
	vc := model.Service.NewServer()
	t.Cleanup(vc.Close)
	return `{"server":"` + vc.URL.Host + `","username":"user","password":"pass","fingerprint":"` + vsphere.Fingerprint(vc.Certificate()) + `"}`
}

// shortScanWait makes connect and refresh answer 202 after d.
func shortScanWait(t *testing.T, d time.Duration) {
	old := scanWait
	scanWait = d
	t.Cleanup(func() { scanWait = old })
}

// started is the 202 answer of a scan that runs on.
func started(t *testing.T, w *httptest.ResponseRecorder) scanning {
	t.Helper()
	var sc scanning
	if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &sc) != nil || !sc.Scanning || sc.ID == "" {
		t.Fatalf("scan start: %d %s", w.Code, w.Body.String())
	}
	return sc
}

// follow polls GET /api/scan?id= until the scan is no longer running.
func follow(t *testing.T, s *Server, id string) *httptest.ResponseRecorder {
	t.Helper()
	for range 600 {
		w := do(t, s, req{path: "/api/scan?id=" + id})
		if w.Code != http.StatusAccepted {
			return w
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the scan did not finish")
	return nil
}

func loadedLive(t *testing.T, w *httptest.ResponseRecorder) bool {
	t.Helper()
	var st stateResponse
	return w.Code == http.StatusOK && json.Unmarshal(w.Body.Bytes(), &st) == nil && st.Loaded && st.Live && !st.Busy
}

// A scan doesn't run in the request that started it: when that request
// goes away (a reverse proxy's timeout, the page closed), the scan goes on
// and loads.
func TestScanOutlivesItsRequest(t *testing.T) {
	body := slowSim(t)
	s := newTestServer(t)
	shown(t, s, body)
	t.Cleanup(func() { s.Shutdown(context.Background()) })
	ctx, cancel := context.WithCancel(context.Background())
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://"+testHost+"/api/connect", strings.NewReader(body))
	r.Host = testHost
	r.Header.Set("Authorization", "Bearer "+testToken)
	r.Header.Set("Content-Type", "application/json")
	time.AfterFunc(300*time.Millisecond, cancel)
	s.Handler().ServeHTTP(httptest.NewRecorder(), r) // returns when the request is cancelled
	s.mu.RLock()
	id := s.job.id
	s.mu.RUnlock()
	if w := follow(t, s, id); !loadedLive(t, w) {
		t.Fatalf("after the request went away: %d %s", w.Code, w.Body.String())
	}
	if w := do(t, s, req{path: "/api/state"}); !loadedLive(t, w) {
		t.Errorf("state: %s", w.Body.String())
	}
}

// A scan longer than scanWait answers 202 at once; the page follows it by
// its id. Following needs the token and the right origin like every API
// call, and an old id doesn't get a later scan's answer.
func TestSlowScanIsFollowed(t *testing.T) {
	shortScanWait(t, 50*time.Millisecond)
	body := slowSim(t)
	s := newTestServer(t)
	shown(t, s, body)
	t.Cleanup(func() { s.Shutdown(context.Background()) })
	if w := do(t, s, req{path: "/api/scan?id=1"}); w.Code != http.StatusNotFound {
		t.Errorf("before any scan: %d", w.Code)
	}
	sc := started(t, do(t, s, req{method: http.MethodPost, path: "/api/connect", body: body}))
	if !strings.HasPrefix(sc.Server, "127.0.0.1:") {
		t.Errorf("server %q", sc.Server)
	}
	if w := do(t, s, req{path: "/api/scan?id=" + sc.ID}); w.Code != http.StatusAccepted {
		t.Errorf("while scanning: %d %s", w.Code, w.Body.String())
	}
	if w := do(t, s, req{path: "/api/scan?id=x" + sc.ID}); w.Code != http.StatusNotFound {
		t.Errorf("another id: %d", w.Code)
	}
	if w := do(t, s, req{path: "/api/state"}); !strings.Contains(w.Body.String(), `"busy":true`) {
		t.Errorf("state while scanning: %s", w.Body.String())
	}
	if w := do(t, s, req{method: http.MethodPost, path: "/api/refresh"}); w.Code != http.StatusConflict {
		t.Errorf("refresh while scanning: %d", w.Code)
	}
	if w := do(t, s, req{path: "/api/scan?id=" + sc.ID, noAuth: true}); w.Code != http.StatusUnauthorized {
		t.Errorf("follow without token: %d", w.Code)
	}
	if w := do(t, s, req{method: http.MethodPost, path: "/api/scan/cancel?id=" + sc.ID, headers: map[string]string{"Origin": "http://evil.example"}}); w.Code != http.StatusForbidden {
		t.Errorf("cancel cross-origin: %d", w.Code)
	}
	if w := follow(t, s, sc.ID); !loadedLive(t, w) {
		t.Fatalf("followed: %d %s", w.Code, w.Body.String())
	}
	// A refresh is a scan too, with an id of its own.
	re := started(t, do(t, s, req{method: http.MethodPost, path: "/api/refresh"}))
	if re.ID == sc.ID {
		t.Error("the refresh has the connect's id")
	}
	if w := do(t, s, req{path: "/api/scan?id=" + sc.ID}); w.Code != http.StatusNotFound {
		t.Errorf("the connect's id after the refresh started: %d %s", w.Code, w.Body.String())
	}
	if w := follow(t, s, re.ID); !loadedLive(t, w) {
		t.Fatalf("refresh followed: %d %s", w.Code, w.Body.String())
	}
}

// A scan's error reaches the page following it as it would have reached
// the request: here, the certificate to check.
func TestFollowedScanError(t *testing.T) {
	shortScanWait(t, 0)
	body, _, _ := strings.Cut(slowSim(t), `,"fingerprint"`)
	s := newTestServer(t)
	sc := started(t, do(t, s, req{method: http.MethodPost, path: "/api/connect", body: body + "}"}))
	w := follow(t, s, sc.ID)
	var refused untrustedCertResponse
	if err := json.Unmarshal(w.Body.Bytes(), &refused); w.Code != http.StatusBadGateway || err != nil || refused.Certificate.Fingerprint == "" ||
		!strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		t.Errorf("followed error: %d %s", w.Code, w.Body.String())
	}
}

// The user can cancel a scan; its session is logged out, not kept.
func TestScanCanBeCancelled(t *testing.T) {
	shortScanWait(t, 50*time.Millisecond)
	body := slowSim(t)
	s := newTestServer(t)
	shown(t, s, body)
	sc := started(t, do(t, s, req{method: http.MethodPost, path: "/api/connect", body: body}))
	wantError(t, do(t, s, req{method: http.MethodPost, path: "/api/scan/cancel?id=0"}), http.StatusConflict, "no scan is running")
	// Without an id (the page has none before the first 202): the running scan.
	if w := do(t, s, req{method: http.MethodPost, path: "/api/scan/cancel"}); w.Code != http.StatusAccepted {
		t.Fatalf("cancel: %d %s", w.Code, w.Body.String())
	}
	wantError(t, follow(t, s, sc.ID), http.StatusBadGateway, "The scan was cancelled.")
	if _, sess := s.current(); sess != nil || s.busy.Load() {
		t.Errorf("after cancel: session %v, busy %v", sess, s.busy.Load())
	}
	wantError(t, do(t, s, req{method: http.MethodPost, path: "/api/scan/cancel?id=" + sc.ID}), http.StatusConflict, "no scan is running")
}

// A panic in a scan (an answer the collector didn't expect) ends that
// scan with an error, not the process, and the server isn't left busy.
func TestScanPanicIsAnError(t *testing.T) {
	s := newTestServer(t)
	r := httptest.NewRequest(http.MethodPost, "http://"+testHost+"/api/connect", nil)
	w := httptest.NewRecorder()
	s.collect(w, r, "vc", func(context.Context) (*vsphere.Session, error) { panic("unexpected answer") }, false)
	wantError(t, w, http.StatusInternalServerError, "failed unexpectedly")
	if s.busy.Load() {
		t.Error("still busy")
	}
}

// Shutdown stops a running scan and waits for it to log out, so no
// vCenter session is left behind.
func TestShutdownStopsARunningScan(t *testing.T) {
	shortScanWait(t, 50*time.Millisecond)
	body := slowSim(t)
	s := newTestServer(t)
	shown(t, s, body)
	started(t, do(t, s, req{method: http.MethodPost, path: "/api/connect", body: body}))
	s.Shutdown(context.Background())
	if !s.job.finished() || s.busy.Load() {
		t.Fatal("Shutdown returned with the scan still running")
	}
	if s.job.ok || !strings.Contains(string(s.job.body), "cancelled") {
		t.Errorf("the scan was not stopped: %s", s.job.body)
	}
	if _, sess := s.current(); sess != nil {
		t.Error("a vCenter session was kept after shutdown")
	}
}

// panicExt panics while the report of a new scan is built: after the scan
// opened its vCenter session, before it was loaded.
type panicExt struct{ fakeExt }

func (e *panicExt) Combine(*inventory.Inventory) *inventory.Inventory { panic("combine") }

// A scan that panics after opening its session logs it out.
func TestScanPanicLogsOut(t *testing.T) {
	sess, _ := startStallingSim(t)
	s := newExtServer(t, &panicExt{})
	r := httptest.NewRequest(http.MethodPost, "http://"+testHost+"/api/connect", nil)
	w := httptest.NewRecorder()
	s.collect(w, r, "vc", func(context.Context) (*vsphere.Session, error) { return sess, nil }, false)
	wantError(t, w, http.StatusInternalServerError, "failed unexpectedly")
	if _, _, err := sess.Collect(context.Background(), s.log); !errors.Is(err, edition.ErrSessionExpired) {
		t.Errorf("the session is still logged in: %v", err)
	}
}
