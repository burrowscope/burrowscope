// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/vmware/govmomi/simulator"

	"github.com/burrowscope/burrowscope/internal/pins"
	"github.com/burrowscope/burrowscope/internal/vsphere"
	"github.com/burrowscope/burrowscope/inventory"
	"github.com/burrowscope/burrowscope/notices"
)

const (
	testPort  = 7600
	testHost  = "127.0.0.1:7600"
	testToken = "test-token-0123456789-abcdefghijklmnopqrstu"
)

func newTestServer(t *testing.T) *Server {
	t.Helper()
	return New(Config{
		Port:   testPort,
		Token:  testToken,
		Static: fstest.MapFS{"index.html": {Data: []byte("<!doctype html><title>t</title>")}},
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:    func() time.Time { return time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC) },
	})
}

// shown records the certificate in a connect body as the one the server
// last showed as untrusted for its server, as if the user had seen the
// trust panel: the body's fingerprint then counts as their confirmation.
func shown(t *testing.T, s *Server, body string) {
	t.Helper()
	var c connectRequest
	if err := json.Unmarshal([]byte(body), &c); err != nil {
		t.Fatal(err)
	}
	key, err := serverKey(c.Server)
	if err != nil {
		t.Fatal(err)
	}
	s.offer(offerKey("", key), c.Fingerprint)
}

type req struct {
	method, path, body string
	headers            map[string]string
	noAuth             bool
}

func do(t *testing.T, s *Server, r req) *httptest.ResponseRecorder {
	t.Helper()
	if r.method == "" {
		r.method = http.MethodGet
	}
	hr := httptest.NewRequest(r.method, "http://"+testHost+r.path, strings.NewReader(r.body))
	hr.Host = testHost
	if !r.noAuth {
		hr.Header.Set("Authorization", "Bearer "+testToken)
	}
	if r.body != "" {
		hr.Header.Set("Content-Type", "application/json")
	}
	for k, v := range r.headers {
		hr.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, hr)
	return w
}

func TestSecurityHeadersOnEveryResponse(t *testing.T) {
	s := newTestServer(t)
	for _, path := range []string{"/", "/api/state", "/api/nope"} {
		w := do(t, s, req{path: path})
		h := w.Header()
		if !strings.Contains(h.Get("Content-Security-Policy"), "script-src 'self'") ||
			strings.Contains(h.Get("Content-Security-Policy"), "unsafe") {
			t.Errorf("%s: weak or missing CSP %q", path, h.Get("Content-Security-Policy"))
		}
		for k, want := range map[string]string{
			"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
		} {
			if got := h.Get(k); got != want {
				t.Errorf("%s: %s = %q, want %q", path, k, got, want)
			}
		}
	}
}

func TestStaticNeedsNoTokenButAPIDoes(t *testing.T) {
	s := newTestServer(t)
	if w := do(t, s, req{path: "/", noAuth: true}); w.Code != http.StatusOK {
		t.Errorf("static without token: %d, want 200", w.Code)
	}
	cases := map[string]map[string]string{
		"no token":        nil,
		"wrong token":     {"Authorization": "Bearer wrong"},
		"token prefix":    {"Authorization": "Bearer " + testToken[:20]},
		"not bearer":      {"Authorization": testToken},
		"token as cookie": {"Cookie": "token=" + testToken},
	}
	for name, headers := range cases {
		if w := do(t, s, req{path: "/api/state", noAuth: true, headers: headers}); w.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d, want 401", name, w.Code)
		}
	}
	if w := do(t, s, req{path: "/api/state"}); w.Code != http.StatusOK {
		t.Errorf("valid token: %d, want 200", w.Code)
	}
}

func TestThirdPartyNoticesArePublicText(t *testing.T) {
	s := newTestServer(t)
	w := do(t, s, req{path: "/third-party-notices.txt", noAuth: true})
	if w.Code != http.StatusOK || w.Body.String() != notices.Text || !strings.HasPrefix(notices.Text, "BurrowScope\n") {
		t.Errorf("notices: %d %.60q", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Errorf("Content-Type %q", ct)
	}
	if w := do(t, s, req{method: http.MethodPost, path: "/third-party-notices.txt", noAuth: true}); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d, want 405", w.Code)
	}
}

func TestRejectsForeignHostHeader(t *testing.T) {
	s := newTestServer(t)
	for _, host := range []string{"evil.example:7600", "127.0.0.1:8080", "127.0.0.1", "localhost.evil.example:7600"} {
		hr := httptest.NewRequest(http.MethodGet, "/api/state", nil)
		hr.Host = host
		hr.Header.Set("Authorization", "Bearer "+testToken)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, hr)
		if w.Code != http.StatusMisdirectedRequest {
			t.Errorf("Host %q: %d, want 421 (DNS rebinding guard)", host, w.Code)
		}
	}
	for _, host := range []string{"localhost:7600", "[::1]:7600"} {
		hr := httptest.NewRequest(http.MethodGet, "/", nil)
		hr.Host = host
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, hr)
		if w.Code != http.StatusOK {
			t.Errorf("Host %q: %d, want 200", host, w.Code)
		}
	}
}

func TestRejectsCrossOriginRequests(t *testing.T) {
	s := newTestServer(t)
	cases := map[string]map[string]string{
		"cross-site fetch":        {"Sec-Fetch-Site": "cross-site"},
		"same-site other port":    {"Sec-Fetch-Site": "same-site"},
		"foreign origin":          {"Origin": "http://evil.example"},
		"other local port origin": {"Origin": "http://127.0.0.1:8080"},
		"https origin, same host": {"Origin": "https://127.0.0.1:7600"},
	}
	for name, headers := range cases {
		w := do(t, s, req{method: http.MethodPost, path: "/api/demo", headers: headers})
		if w.Code != http.StatusForbidden {
			t.Errorf("%s: %d, want 403", name, w.Code)
		}
	}
	ok := do(t, s, req{method: http.MethodPost, path: "/api/demo", headers: map[string]string{"Origin": "http://" + testHost, "Sec-Fetch-Site": "same-origin"}})
	if ok.Code != http.StatusOK {
		t.Errorf("same-origin POST: %d, want 200", ok.Code)
	}
}

func TestPostBodyMustBeJSON(t *testing.T) {
	s := newTestServer(t)
	w := do(t, s, req{method: http.MethodPost, path: "/api/connect", body: "server=x", headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}})
	if w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("form body: %d, want 415", w.Code)
	}
}

func TestConnectValidation(t *testing.T) {
	s := newTestServer(t)
	cases := map[string]struct {
		body string
		code int
	}{
		"bad json":         {`{`, http.StatusBadRequest},
		"url not host":     {`{"server":"https://evil.example/x","username":"u"}`, http.StatusBadRequest},
		"userinfo":         {`{"server":"a@b","username":"u"}`, http.StatusBadRequest},
		"missing username": {`{"server":"vcsa.example","username":" "}`, http.StatusBadRequest},
		"oversized":        {`{"server":"` + strings.Repeat("a", maxConnectBody) + `"}`, http.StatusRequestEntityTooLarge},
	}
	for name, c := range cases {
		if w := do(t, s, req{method: http.MethodPost, path: "/api/connect", body: c.body}); w.Code != c.code {
			t.Errorf("%s: %d, want %d (%s)", name, w.Code, c.code, w.Body.String())
		}
	}
}

func TestDemoFlowAndExports(t *testing.T) {
	s := newTestServer(t)
	if w := do(t, s, req{path: "/api/overview"}); w.Code != http.StatusConflict {
		t.Errorf("overview before load: %d, want 409", w.Code)
	}
	do(t, s, req{method: http.MethodPost, path: "/api/demo"})

	var views []map[string]any
	w := do(t, s, req{path: "/api/views"})
	if err := json.Unmarshal(w.Body.Bytes(), &views); err != nil || len(views) != 30 {
		t.Fatalf("views: %d entries, err %v", len(views), err)
	}
	// Views carry cells only; a row's detail is fetched when it is opened.
	if w := do(t, s, req{path: "/api/views/vms"}); w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"detail"`) {
		t.Errorf("vms view: %d, detail included: %v", w.Code, strings.Contains(w.Body.String(), `"detail"`))
	}
	var row struct {
		Detail []struct {
			Title string `json:"title"`
		} `json:"detail"`
	}
	var vms struct {
		Rev uint64 `json:"rev"`
	}
	_ = json.Unmarshal(do(t, s, req{path: "/api/views/vms"}).Body.Bytes(), &vms)
	rev := "?rev=" + strconv.FormatUint(vms.Rev, 10)
	w = do(t, s, req{path: "/api/views/vms/rows/0" + rev})
	if err := json.Unmarshal(w.Body.Bytes(), &row); err != nil || w.Code != http.StatusOK || len(row.Detail) == 0 || row.Detail[0].Title == "" {
		t.Errorf("row detail: %d %s", w.Code, w.Body.String())
	}
	for _, path := range []string{"/api/views/vms/rows/-1", "/api/views/vms/rows/99999", "/api/views/vms/rows/x", "/api/views/nope/rows/0"} {
		if w := do(t, s, req{path: path + rev}); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", path, w.Code)
		}
	}
	// Row numbers belong to one version of the report: once it is replaced
	// (here by loading the demo again), the old numbers are refused rather
	// than answered from rows that may have moved.
	do(t, s, req{method: http.MethodPost, path: "/api/demo"})
	for _, path := range []string{"/api/views/vms/rows/0" + rev, "/api/views/vms/rows/0"} {
		if w := do(t, s, req{path: path}); w.Code != http.StatusPreconditionFailed {
			t.Errorf("%s after the report changed: %d, want 412", path, w.Code)
		}
	}
	if w := do(t, s, req{path: "/api/views/../etc"}); w.Code == http.StatusOK {
		t.Errorf("path traversal view id returned 200")
	}
	if w := do(t, s, req{path: "/api/views/nope"}); w.Code != http.StatusNotFound {
		t.Errorf("unknown view: %d, want 404", w.Code)
	}

	for path, ctype := range map[string]string{
		"/api/export/csv/vms": "text/csv", "/api/export/xlsx": "application/vnd.openxmlformats", "/api/export/json": "application/json",
	} {
		w := do(t, s, req{path: path})
		if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), ctype) {
			t.Errorf("%s: %d %q", path, w.Code, w.Header().Get("Content-Type"))
		}
		if !strings.HasPrefix(w.Header().Get("Content-Disposition"), `attachment; filename="burrowscope-vcsa01.demo.local-`) {
			t.Errorf("%s: Content-Disposition %q", path, w.Header().Get("Content-Disposition"))
		}
	}

	// A saved scan round-trips through import.
	saved := do(t, s, req{path: "/api/export/json"}).Body.String()
	do(t, s, req{method: http.MethodPost, path: "/api/disconnect"})
	if w := do(t, s, req{method: http.MethodPost, path: "/api/import", body: saved}); w.Code != http.StatusOK {
		t.Fatalf("import: %d %s", w.Code, w.Body.String())
	}
	_, sess := s.current()
	inv, _ := s.current()
	if sess != nil || inv.Source.Kind != inventory.SourceImported || len(inv.VMs) == 0 {
		t.Errorf("after import: kind=%q vms=%d live=%v", inv.Source.Kind, len(inv.VMs), sess != nil)
	}
}

func TestImportRejectsUnknownSchema(t *testing.T) {
	s := newTestServer(t)
	if w := do(t, s, req{method: http.MethodPost, path: "/api/import", body: `{"schemaVersion":99}`}); w.Code != http.StatusBadRequest {
		t.Errorf("schema 99: %d, want 400", w.Code)
	}
}

func TestFileNameIsSafe(t *testing.T) {
	inv := &inventory.Inventory{Source: inventory.Source{Server: `evil"; filename=x.exe\r\n`}}
	name := fileName(inv, "vms", "csv")
	if strings.ContainsAny(name, "\"\r\n;\\ ") {
		t.Errorf("unsafe file name %q", name)
	}
}

func TestConnectToSimulator(t *testing.T) {
	model := simulator.VPX()
	defer model.Remove()
	if err := model.Create(); err != nil {
		t.Fatal(err)
	}
	model.Service.TLS = new(tls.Config)
	vc := model.Service.NewServer()
	defer vc.Close()

	s := newTestServer(t)

	// The simulator's self-signed certificate is refused, with the details
	// the user needs to check and pin it.
	body := `{"server":"` + vc.URL.Host + `","username":"user","password":"pass"}`
	w := do(t, s, req{method: http.MethodPost, path: "/api/connect", body: body})
	var refused untrustedCertResponse
	if err := json.Unmarshal(w.Body.Bytes(), &refused); w.Code != http.StatusBadGateway || err != nil ||
		refused.Certificate.Fingerprint != vsphere.Fingerprint(vc.Certificate()) || refused.Certificate.Changed {
		t.Fatalf("untrusted cert: %d %s", w.Code, w.Body.String())
	}

	body = `{"server":"` + vc.URL.Host + `","username":"user","password":"pass","fingerprint":"` + refused.Certificate.Fingerprint + `"}`
	w = do(t, s, req{method: http.MethodPost, path: "/api/connect", body: body})
	if w.Code != http.StatusOK {
		t.Fatalf("connect: %d %s", w.Code, w.Body.String())
	}
	var st stateResponse
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil || !st.Loaded || !st.Live {
		t.Fatalf("state after connect: %+v (%v)", st, err)
	}
	// Datastore files arrive in the background, then the views fill in.
	waitNotPending(t, s)
	if w := do(t, s, req{path: "/api/views/files"}); !strings.Contains(w.Body.String(), `"collected":true`) {
		t.Errorf("files view after background listing: %s", w.Body.String())
	}
	if w := do(t, s, req{method: http.MethodPost, path: "/api/refresh"}); w.Code != http.StatusOK {
		t.Errorf("refresh: %d %s", w.Code, w.Body.String())
	}

	// Disconnecting while files are listed cancels the listing; it must
	// not bring the closed scan back when it would have finished.
	do(t, s, req{method: http.MethodPost, path: "/api/disconnect"})
	waitNotPending(t, s)
	if w := do(t, s, req{path: "/api/state"}); strings.Contains(w.Body.String(), `"loaded":true`) {
		t.Errorf("scan came back after disconnect: %s", w.Body.String())
	}
	// This server keeps no pins (as in network mode): the certificate is
	// shown again, and the fingerprint counts only once confirmed again.
	body = `{"server":"` + vc.URL.Host + `","username":"user","password":"pass","fingerprint":"` + refused.Certificate.Fingerprint + `"}`
	if w := do(t, s, req{method: http.MethodPost, path: "/api/connect", body: body}); w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), `"certificate"`) {
		t.Fatalf("reconnect without a store: %d %s", w.Code, w.Body.String())
	}
	if w := do(t, s, req{method: http.MethodPost, path: "/api/connect", body: body}); w.Code != http.StatusOK {
		t.Fatalf("reconnect, confirmed: %d %s", w.Code, w.Body.String())
	}

	// A malformed fingerprint never reaches the network.
	body = `{"server":"` + vc.URL.Host + `","username":"user","password":"pass","fingerprint":"AB:CD"}`
	if w := do(t, s, req{method: http.MethodPost, path: "/api/connect", body: body}); w.Code != http.StatusBadRequest {
		t.Errorf("bad fingerprint: %d %s", w.Code, w.Body.String())
	}
	s.Close(t.Context())
}

func redeem(t *testing.T, s *Server, code string) *httptest.ResponseRecorder {
	t.Helper()
	return do(t, s, req{method: http.MethodPost, path: "/api/session", body: `{"boot":"` + code + `"}`, noAuth: true})
}

func TestBootCodeIsSingleUseAndRotatesOnReuse(t *testing.T) {
	var rotated string
	s := New(Config{
		Port: testPort, Static: fstest.MapFS{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		OnTokenRotated: func(tok string) { rotated = tok },
	})
	if strings.Contains(s.BootCode(), s.Token()) || s.BootCode() == s.Token() {
		t.Fatal("boot code must differ from the token")
	}
	if w := redeem(t, s, "wrong-code-0123456789-abcdefghijklmnop"); w.Code != http.StatusUnauthorized {
		t.Errorf("wrong code: %d, want 401", w.Code)
	}
	w := redeem(t, s, s.BootCode())
	var got struct{ Token string }
	if err := json.Unmarshal(w.Body.Bytes(), &got); w.Code != http.StatusOK || err != nil || got.Token != s.Token() {
		t.Fatalf("first redeem: %d %s", w.Code, w.Body.String())
	}
	old := got.Token

	// A second redemption means someone raced for the code: revoke.
	if w := redeem(t, s, s.BootCode()); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "already used") {
		t.Errorf("second redeem: %d %s", w.Code, w.Body.String())
	}
	if rotated == "" || rotated == old || s.Token() != rotated {
		t.Fatalf("token not rotated (old %q, rotated %q)", old, rotated)
	}
	hr := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	hr.Host = testHost
	hr.Header.Set("Authorization", "Bearer "+old)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, hr)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("old token after rotation: %d, want 401", rec.Code)
	}
	// Further redemptions are refused too, but rotate (and notify, which is
	// a message box in the Windows app) only once: a local user replaying
	// the code can't flood the screen or keep revoking the user's session.
	rotations := 0
	s.auth.onRotate = func(string) { rotations++ }
	for range 50 {
		if w := redeem(t, s, s.BootCode()); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "already used") {
			t.Fatalf("later redeem: %d %s", w.Code, w.Body.String())
		}
	}
	if rotations != 0 || s.Token() != rotated {
		t.Errorf("later redemptions rotated %d times (token %q, want %q)", rotations, s.Token(), rotated)
	}
}

func TestBootCodeExpires(t *testing.T) {
	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	s := New(Config{Port: testPort, Static: fstest.MapFS{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }})
	now = now.Add(bootTTL + time.Second)
	if w := redeem(t, s, s.BootCode()); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "expired") {
		t.Errorf("expired code: %d %s", w.Code, w.Body.String())
	}
}

func TestBootCodeRefusedCrossOrigin(t *testing.T) {
	s := newTestServer(t)
	w := do(t, s, req{method: http.MethodPost, path: "/api/session", body: `{"boot":"` + s.BootCode() + `"}`, noAuth: true,
		headers: map[string]string{"Sec-Fetch-Site": "cross-site"}})
	if w.Code != http.StatusForbidden {
		t.Errorf("cross-site redeem: %d, want 403", w.Code)
	}
}

func TestStateChangesRefusedWhileScanning(t *testing.T) {
	s := newTestServer(t)
	s.busy.Store(true)
	for _, path := range []string{"/api/disconnect", "/api/demo", "/api/import"} {
		if w := do(t, s, req{method: http.MethodPost, path: path, body: `{"schemaVersion":1}`}); w.Code != http.StatusConflict {
			t.Errorf("%s while busy: %d, want 409", path, w.Code)
		}
	}
}

func TestImportRejectsOversizedInventories(t *testing.T) {
	s := newTestServer(t)
	body := `{"schemaVersion":1,"clusters":[` + strings.TrimSuffix(strings.Repeat(`{},`, inventory.MaxClusters+1), ",") + `]}`
	if w := do(t, s, req{method: http.MethodPost, path: "/api/import", body: body}); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("too many clusters: %d, want 413", w.Code)
	}
}

// waitNotPending waits for background collection (datastore files) to end.
func waitNotPending(t *testing.T, s *Server) {
	t.Helper()
	for range 200 {
		var st stateResponse
		if err := json.Unmarshal(do(t, s, req{path: "/api/state"}).Body.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		if len(st.Pending) == 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("background collection did not finish")
}

// A code used once and then leaked (it stays on the browser's command line)
// must not let anyone revoke the session after it has expired.
func TestExpiredUsedBootCodeCannotRevoke(t *testing.T) {
	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	rotations := 0
	s := New(Config{
		Port: testPort, Static: fstest.MapFS{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now: func() time.Time { return now }, OnTokenRotated: func(string) { rotations++ },
	})
	if w := redeem(t, s, s.BootCode()); w.Code != http.StatusOK {
		t.Fatalf("first redeem: %d", w.Code)
	}
	tok := s.Token()
	now = now.Add(bootTTL + time.Second)
	if w := redeem(t, s, s.BootCode()); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "expired") {
		t.Errorf("stale code: %d %s", w.Code, w.Body.String())
	}
	if rotations != 0 || s.Token() != tok {
		t.Error("an expired code rotated the token")
	}
}

// A launch link that expires before the browser opens it calls
// OnBootExpired once, so the windowless app can show the private link
// instead. A code that was used and then leaked never does.
func TestUnusedExpiredBootCodeReportsOnce(t *testing.T) {
	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	calls := 0
	s := New(Config{
		Port: testPort, Static: fstest.MapFS{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now: func() time.Time { return now }, OnBootExpired: func() { calls++ },
	})
	now = now.Add(bootTTL + time.Second)
	for range 2 {
		if w := redeem(t, s, s.BootCode()); w.Code != http.StatusUnauthorized {
			t.Fatalf("expired code: %d", w.Code)
		}
	}
	if calls != 1 {
		t.Errorf("OnBootExpired called %d times, want 1", calls)
	}

	used := New(Config{
		Port: testPort, Static: fstest.MapFS{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now: func() time.Time { return now }, OnBootExpired: func() { calls++ },
	})
	redeem(t, used, used.BootCode())
	now = now.Add(bootTTL + time.Second)
	redeem(t, used, used.BootCode())
	if calls != 1 {
		t.Error("a used, leaked code called OnBootExpired")
	}
}

// After Shutdown, a scan is cancelled and no vCenter session is kept.
func TestShutdownCancelsScans(t *testing.T) {
	model := simulator.VPX()
	defer model.Remove()
	if err := model.Create(); err != nil {
		t.Fatal(err)
	}
	model.Service.TLS = new(tls.Config)
	vc := model.Service.NewServer()
	defer vc.Close()

	s := newTestServer(t)
	s.Shutdown(t.Context())
	body := `{"server":"` + vc.URL.Host + `","username":"user","password":"pass","fingerprint":"` + vsphere.Fingerprint(vc.Certificate()) + `"}`
	if w := do(t, s, req{method: http.MethodPost, path: "/api/connect", body: body}); w.Code == http.StatusOK {
		t.Errorf("connect after shutdown succeeded: %s", w.Body.String())
	}
	if _, sess := s.current(); sess != nil {
		t.Error("a vCenter session was kept after shutdown")
	}
}

// A saved scan's report is as of when it was collected: opened 60 days
// later, a snapshot 3 days old then is still 3 days old.
func TestSavedScanAgesAsOfCollection(t *testing.T) {
	s := newTestServer(t)
	collected := s.now().AddDate(0, 0, -60)
	inv := inventory.Inventory{SchemaVersion: inventory.SchemaVersion, Source: inventory.Source{Server: "vc", CollectedAt: collected},
		VMs: []inventory.VM{{Name: "vm1", Snapshots: []inventory.Snapshot{{Name: "before-upgrade", Created: collected.AddDate(0, 0, -3)}}}}}
	b, err := json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}
	if w := do(t, s, req{method: http.MethodPost, path: "/api/import", body: string(b)}); w.Code != http.StatusOK {
		t.Fatalf("import: %d %s", w.Code, w.Body.String())
	}
	w := do(t, s, req{path: "/api/views/snapshots"})
	if !strings.Contains(w.Body.String(), `"3 days"`) || strings.Contains(w.Body.String(), `"63 days"`) {
		t.Errorf("snapshot age not as of the scan: %s", w.Body.String())
	}
}

// Download names carry the scan's time in local time, and a CSV of a view
// missing datastores' files says it is partial; the view itself says why.
func TestDownloadNamesAndPartialFiles(t *testing.T) {
	defer func(l *time.Location) { downloadZone = l }(downloadZone)
	downloadZone = time.FixedZone("UTC-5", -5*60*60)
	s := newTestServer(t)
	scan := `{"schemaVersion":1,"source":{"kind":"live","server":"vc1","collectedAt":"2026-12-11T10:30:00Z"},` +
		`"files":[{"datastore":"ds1","path":"a/a.vmdk","type":"Virtual disk"}],` +
		`"filesUnlisted":[{"datastore":"ds2","reason":"Permission denied."}]}`
	if w := do(t, s, req{method: http.MethodPost, path: "/api/import", body: scan}); w.Code != http.StatusOK {
		t.Fatalf("import: %d %s", w.Code, w.Body.String())
	}
	for path, want := range map[string]string{
		"/api/export/csv/files":   "burrowscope-vc1-files-partial-20261211-0530.csv",
		"/api/export/csv/orphans": "burrowscope-vc1-orphans-partial-20261211-0530.csv",
		"/api/export/csv/vms":     "burrowscope-vc1-vms-20261211-0530.csv",
		"/api/export/xlsx":        "burrowscope-vc1-all-20261211-0530.xlsx",
		"/api/export/json":        "burrowscope-vc1-scan-20261211-0530.json",
	} {
		if got := do(t, s, req{path: path}).Header().Get("Content-Disposition"); got != `attachment; filename="`+want+`"` {
			t.Errorf("%s: %s, want %s", path, got, want)
		}
	}
	var files struct {
		Partial string `json:"partial"`
	}
	if err := json.Unmarshal(do(t, s, req{path: "/api/views/files"}).Body.Bytes(), &files); err != nil || !strings.Contains(files.Partial, "ds2") {
		t.Errorf("files view partial %q (%v)", files.Partial, err)
	}
	if !strings.Contains(do(t, s, req{path: "/api/export/json"}).Body.String(), `"filesUnlisted":[{"datastore":"ds2"`) {
		t.Error("saved scan lost filesUnlisted")
	}
}

// Scan data is gzipped for a browser that accepts it, and reads the same;
// responses with a secret in them (the token) never are (BREACH).
func TestScanDataIsGzipped(t *testing.T) {
	s := newTestServer(t)
	do(t, s, req{method: http.MethodPost, path: "/api/demo"})
	gz := map[string]string{"Accept-Encoding": "gzip, deflate, br"}
	for _, path := range []string{"/api/overview", "/api/views", "/api/views/vms", "/api/export/csv/vms", "/api/export/json"} {
		plain := do(t, s, req{path: path})
		w := do(t, s, req{path: path, headers: gz})
		if w.Code != http.StatusOK || w.Header().Get("Content-Encoding") != "gzip" || !strings.Contains(w.Header().Get("Vary"), "Accept-Encoding") {
			t.Errorf("%s: %d, Content-Encoding %q, Vary %q", path, w.Code, w.Header().Get("Content-Encoding"), w.Header().Get("Vary"))
			continue
		}
		zr, err := gzip.NewReader(w.Body)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		got, err := io.ReadAll(zr)
		if err != nil || string(got) != plain.Body.String() {
			t.Errorf("%s: gzipped body differs (%v): %d bytes vs %d", path, err, len(got), plain.Body.Len())
		}
		if plain.Header().Get("Content-Encoding") != "" {
			t.Errorf("%s: compressed without Accept-Encoding", path)
		}
		if w := do(t, s, req{path: path, headers: map[string]string{"Accept-Encoding": "gzip;q=0, br"}}); w.Header().Get("Content-Encoding") != "" {
			t.Errorf("%s: compressed though gzip;q=0", path)
		}
	}

	// The launch code's answer carries the token: never compressed.
	s = New(Config{Port: testPort, Static: fstest.MapFS{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	w := do(t, s, req{method: http.MethodPost, path: "/api/session", body: `{"boot":"` + s.BootCode() + `"}`, noAuth: true, headers: gz})
	if w.Code != http.StatusOK || w.Header().Get("Content-Encoding") != "" || !strings.Contains(w.Body.String(), s.Token()) {
		t.Errorf("session: %d, Content-Encoding %q", w.Code, w.Header().Get("Content-Encoding"))
	}
}

// A certificate fingerprint sent with a connect counts only as the user's
// answer to the untrusted certificate the server just showed them. One the
// browser merely sends (a page could have planted it in its storage) is
// ignored. A confirmed one is saved, and later connects use it unasked.
func TestPinsAreConfirmedThenSaved(t *testing.T) {
	model := simulator.VPX()
	defer model.Remove()
	if err := model.Create(); err != nil {
		t.Fatal(err)
	}
	model.Service.TLS = new(tls.Config)
	vc := model.Service.NewServer()
	defer vc.Close()
	fp := vsphere.Fingerprint(vc.Certificate())
	other := strings.Repeat("AB:", 31) + "AB"
	key, err := serverKey(vc.URL.Host)
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "burrowscope", "pins.json")
	store := pins.Open(path, func(fp string) bool { p, err := vsphere.ParseFingerprint(fp); return err == nil && p == fp && p != "" })
	s := New(Config{
		Port: testPort, Token: testToken, Static: fstest.MapFS{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Pins: store,
	})
	t.Cleanup(func() { s.Shutdown(context.Background()) })
	connect := func(fingerprint string) *httptest.ResponseRecorder {
		body := `{"server":"` + vc.URL.Host + `","username":"user","password":"pass","fingerprint":"` + fingerprint + `"}`
		return do(t, s, req{method: http.MethodPost, path: "/api/connect", body: body})
	}
	untrusted := func(w *httptest.ResponseRecorder, changed bool) {
		t.Helper()
		var r untrustedCertResponse
		if err := json.Unmarshal(w.Body.Bytes(), &r); w.Code != http.StatusBadGateway || err != nil || r.Certificate.Fingerprint != fp || r.Certificate.Changed != changed {
			t.Fatalf("want the untrusted certificate (changed %v): %d %s", changed, w.Code, w.Body.String())
		}
	}
	saved := func() string {
		t.Helper()
		got, err := store.Get(key)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	// The right fingerprint, never shown to the user: not trusted, not saved.
	untrusted(connect(fp), false)
	if saved() != "" {
		t.Fatal("an unconfirmed fingerprint was saved")
	}
	// Now it was shown: the same fingerprint is the user's confirmation.
	if w := connect(fp); w.Code != http.StatusOK {
		t.Fatalf("confirmed: %d %s", w.Code, w.Body.String())
	}
	if saved() != fp {
		t.Fatalf("saved pin %q, want %q", saved(), fp)
	}
	waitNotPending(t, s)
	do(t, s, req{method: http.MethodPost, path: "/api/disconnect"})

	// Later connects use the saved pin with no fingerprint sent, and one
	// sent that wasn't confirmed changes nothing.
	if w := connect(""); w.Code != http.StatusOK {
		t.Fatalf("with the saved pin: %d %s", w.Code, w.Body.String())
	}
	waitNotPending(t, s)
	do(t, s, req{method: http.MethodPost, path: "/api/disconnect"})
	if w := connect(other); w.Code != http.StatusOK || saved() != fp {
		t.Fatalf("an unconfirmed other fingerprint: %d %s, saved %q", w.Code, w.Body.String(), saved())
	}
	waitNotPending(t, s)
	do(t, s, req{method: http.MethodPost, path: "/api/disconnect"})

	// A different saved pin: the certificate is shown as changed.
	if err := store.Set(key, other); err != nil {
		t.Fatal(err)
	}
	untrusted(connect(""), true)
}

// In network mode a certificate shown to one user can't be confirmed by
// another: each confirms what they were shown.
func TestConfirmationIsPerUser(t *testing.T) {
	s := newTestServer(t)
	fp := strings.Repeat("AB:", 31) + "AB"
	s.offer(offerKey("alice", "vc:443"), fp)
	if pin := s.pinFor(offerKey("bob", "vc:443"), "vc:443", fp); pin != "" {
		t.Errorf("bob used alice's confirmation: %q", pin)
	}
	if pin := s.pinFor(offerKey("alice", "vc:443"), "vc:443", fp); pin != fp {
		t.Errorf("alice's own confirmation: %q", pin)
	}
	// One answer per showing.
	if pin := s.pinFor(offerKey("alice", "vc:443"), "vc:443", fp); pin != "" {
		t.Errorf("a confirmation used twice: %q", pin)
	}
}
