// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/vmware/govmomi/simulator"

	"github.com/burrowscope/burrowscope/edition"
	"github.com/burrowscope/burrowscope/internal/vsphere"
	"github.com/burrowscope/burrowscope/inventory"
)

// combineExt is an extension that holds one more scan of its own: a live
// one it connects to (POST /api/ext/second) and rescans on Refresh. The
// report shows both (Combiner), and it logs out when the server shuts down.
type combineExt struct {
	fakeExt
	mu       sync.Mutex
	sess     edition.Session
	second   *inventory.Inventory
	rescans  int
	closed   bool
	busyHeld bool
}

func (e *combineExt) Routes(mux *http.ServeMux, h edition.Host) {
	e.fakeExt.Routes(mux, h)
	mux.HandleFunc("POST /api/ext/second", func(w http.ResponseWriter, r *http.Request) {
		var cred edition.Credentials
		if err := json.NewDecoder(r.Body).Decode(&cred); err != nil {
			h.WriteError(w, http.StatusBadRequest, "bad body")
			return
		}
		release, ok := h.TryBusy()
		if !ok {
			h.WriteError(w, http.StatusConflict, "busy")
			return
		}
		defer release()
		_, again := h.TryBusy()
		e.mu.Lock()
		e.busyHeld = !again
		e.mu.Unlock()
		sess, err := h.Connect(r.Context(), cred)
		if err != nil {
			h.WriteConnectError(w, err)
			return
		}
		inv, files, err := sess.Scan(r.Context())
		if err != nil {
			h.WriteConnectError(w, err)
			return
		}
		if files != nil {
			if withFiles := files(r.Context(), inv); withFiles != nil {
				inv = withFiles
			}
		}
		e.mu.Lock()
		e.sess, e.second = sess, inv
		e.mu.Unlock()
		h.Rebuild()
		h.WriteState(w, r)
	})
}

func (e *combineExt) Combine(inv *inventory.Inventory) *inventory.Inventory {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.second == nil {
		return nil
	}
	c := *inv
	c.Source.Server = "2 vCenters"
	c.Sources = []inventory.Source{inv.Source, e.second.Source}
	c.VMs = append(append([]inventory.VM{}, inv.VMs...), e.second.VMs...)
	return &c
}

func (e *combineExt) Rescan(ctx context.Context) {
	e.mu.Lock()
	sess := e.sess
	e.rescans++
	e.mu.Unlock()
	if sess == nil {
		return
	}
	if inv, _, err := sess.Scan(ctx); err == nil {
		e.mu.Lock()
		e.second = inv
		e.mu.Unlock()
	}
}

func (e *combineExt) Close(ctx context.Context) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.sess != nil {
		_ = e.sess.Logout(ctx)
	}
	e.closed = true
}

func TestCombineRescanAndClose(t *testing.T) {
	model := simulator.VPX()
	defer model.Remove()
	if err := model.Create(); err != nil {
		t.Fatal(err)
	}
	model.Service.TLS = new(tls.Config)
	vc := model.Service.NewServer()
	defer vc.Close()
	fp := vsphere.Fingerprint(vc.Certificate())

	ext := &combineExt{}
	s := newExtServer(t, ext)
	cred := `{"server":"` + vc.URL.Host + `","username":"user","password":"pass"`

	// Connect uses the connect form's checks and error answers.
	if w := do(t, s, req{method: http.MethodPost, path: "/api/ext/second", body: `{"server":"","username":"u"}`}); w.Code != http.StatusBadRequest {
		t.Errorf("empty server: %d %s", w.Code, w.Body.String())
	}
	w := do(t, s, req{method: http.MethodPost, path: "/api/ext/second", body: cred + `}`})
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), `"fingerprint":"`+fp+`"`) {
		t.Fatalf("untrusted certificate: %d %s", w.Code, w.Body.String())
	}

	// The loaded scan is the demo; the extension adds a live scan of the
	// simulator, and the report, state and exports show both.
	do(t, s, req{method: http.MethodPost, path: "/api/demo"})
	demoVMs := len(s.inv.VMs)
	w = do(t, s, req{method: http.MethodPost, path: "/api/ext/second", body: cred + `,"fingerprint":"` + fp + `"}`})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"server":"2 vCenters"`) {
		t.Fatalf("second vCenter: %d %s", w.Code, w.Body.String())
	}
	if !ext.busyHeld || s.busy.Load() {
		t.Errorf("TryBusy: held during the scan %v, still busy after %v", ext.busyHeld, s.busy.Load())
	}
	var saved inventory.Inventory
	if err := json.Unmarshal(do(t, s, req{path: "/api/export/json"}).Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if len(saved.Sources) != 2 || len(saved.VMs) <= demoVMs || len(s.inv.VMs) != demoVMs {
		t.Errorf("export: %d sources, %d VMs (loaded scan %d, demo %d)", len(saved.Sources), len(saved.VMs), len(s.inv.VMs), demoVMs)
	}
	if v, _ := s.rep.View("vms"); len(v.Rows) != len(saved.VMs) {
		t.Errorf("VMs view has %d rows, combined scan %d VMs", len(v.Rows), len(saved.VMs))
	}

	// Refresh needs a live loaded scan, and then rescans the extension too.
	body := cred + `,"fingerprint":"` + fp + `"}`
	shown(t, s, body)
	if w := do(t, s, req{method: http.MethodPost, path: "/api/connect", body: body}); w.Code != http.StatusOK {
		t.Fatalf("connect: %d %s", w.Code, w.Body.String())
	}
	waitNotPending(t, s)
	if w := do(t, s, req{method: http.MethodPost, path: "/api/refresh"}); w.Code != http.StatusOK || ext.rescans != 1 {
		t.Errorf("refresh: %d, rescans %d", w.Code, ext.rescans)
	}
	// A plain connect is not a refresh.
	if ext.rescans != 1 {
		t.Errorf("rescans = %d", ext.rescans)
	}

	s.Shutdown(t.Context())
	if !ext.closed {
		t.Error("Shutdown did not close the extension")
	}
}
