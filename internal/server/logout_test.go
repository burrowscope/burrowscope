// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vmware/govmomi/simulator"

	"github.com/burrowscope/burrowscope/internal/vsphere"
	"github.com/burrowscope/burrowscope/inventory"
)

// stallProxy relays TCP to a vCenter until stall is set; from then on it
// swallows everything both ways, like a vCenter that stopped answering, so
// a request on the session (Logout) waits until its context ends.
type stallProxy struct {
	stall atomic.Bool
	mu    sync.Mutex
	conns []net.Conn
}

func (p *stallProxy) relay(dst, src net.Conn) {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if err != nil {
			return
		}
		if !p.stall.Load() {
			if _, err := dst.Write(buf[:n]); err != nil {
				return
			}
		}
	}
}

// startStallingSim returns a session with a vCenter simulator behind a
// stallProxy.
func startStallingSim(t *testing.T) (*vsphere.Session, *stallProxy) {
	t.Helper()
	model := simulator.VPX()
	t.Cleanup(model.Remove)
	if err := model.Create(); err != nil {
		t.Fatal(err)
	}
	model.Service.TLS = new(tls.Config)
	vc := model.Service.NewServer()
	t.Cleanup(vc.Close)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &stallProxy{}
	t.Cleanup(func() {
		_ = ln.Close()
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, c := range p.conns {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", vc.URL.Host)
			if err != nil {
				_ = c.Close()
				continue
			}
			p.mu.Lock()
			p.conns = append(p.conns, c, up)
			p.mu.Unlock()
			go p.relay(up, c)
			go p.relay(c, up)
		}
	}()
	sess, err := vsphere.Connect(t.Context(), vsphere.Credentials{Server: ln.Addr().String(), Username: "user", Password: "pass", Fingerprint: vsphere.Fingerprint(vc.Certificate())})
	if err != nil {
		t.Fatal(err)
	}
	return sess, p
}

// shortLogout shortens logoutTimeout for the test.
func shortLogout(t *testing.T) {
	old := logoutTimeout
	logoutTimeout = 200 * time.Millisecond
	t.Cleanup(func() { logoutTimeout = old })
}

// within fails the test if f doesn't return in time.
func within(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s: still waiting for vCenter to log out", what)
	}
}

// Disconnect from a vCenter that stopped answering doesn't wait for it
// longer than logoutTimeout, even though the request itself never ends.
func TestDisconnectFromStalledVCenter(t *testing.T) {
	shortLogout(t)
	sess, p := startStallingSim(t)
	s := newTestServer(t)
	s.load(&inventory.Inventory{Source: inventory.Source{Server: "vc"}}, sess)
	p.stall.Store(true)
	within(t, "disconnect", func() {
		if w := do(t, s, req{method: http.MethodPost, path: "/api/disconnect"}); w.Code != http.StatusOK {
			t.Errorf("disconnect: %d %s", w.Code, w.Body.String())
		}
	})
	if _, cur := s.current(); cur != nil {
		t.Error("disconnect kept the session")
	}
}

// After a failed scan, logging out of its new session doesn't hold busy
// for longer than logoutTimeout when vCenter stopped answering.
func TestFailedScanLogoutFromStalledVCenter(t *testing.T) {
	shortLogout(t)
	sess, p := startStallingSim(t)
	s := newTestServer(t)
	r := httptest.NewRequest(http.MethodPost, "http://"+testHost+"/api/connect", nil)
	w := httptest.NewRecorder()
	within(t, "failed scan", func() {
		s.collect(w, r, "vc", func(context.Context) (*vsphere.Session, error) {
			p.stall.Store(true)
			s.job.cancel() // the user cancelled: the scan fails at once
			return sess, nil
		}, false)
	})
	if w.Code != http.StatusBadGateway || s.busy.Load() {
		t.Errorf("failed scan: %d %s, busy %v", w.Code, w.Body.String(), s.busy.Load())
	}
}

// A refresh whose session vCenter no longer knows (it timed out) lets the
// session go, so the scan shows as not live, and says to connect again
// instead of showing the raw fault.
func TestRefreshWithExpiredSession(t *testing.T) {
	model := simulator.VPX()
	t.Cleanup(model.Remove)
	if err := model.Create(); err != nil {
		t.Fatal(err)
	}
	model.Service.TLS = new(tls.Config)
	vc := model.Service.NewServer()
	t.Cleanup(vc.Close)
	sess, err := vsphere.Connect(t.Context(), vsphere.Credentials{Server: vc.URL.Host, Username: "user", Password: "pass", Fingerprint: vsphere.Fingerprint(vc.Certificate())})
	if err != nil {
		t.Fatal(err)
	}
	s := newTestServer(t)
	s.load(&inventory.Inventory{SchemaVersion: inventory.SchemaVersion, Source: inventory.Source{Kind: inventory.SourceLive, Server: vc.URL.Host}}, sess)
	model.Service.AddFaultRule(&simulator.FaultInjectionRule{
		MethodName: "CreateContainerView", ObjectType: "*", ObjectName: "*", Probability: 1, Enabled: true,
		FaultType: simulator.FaultTypeNotAuthenticated,
	})

	w := do(t, s, req{method: http.MethodPost, path: "/api/refresh"})
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "session has expired") || strings.Contains(w.Body.String(), "NotAuthenticated") {
		t.Errorf("refresh: %d %s", w.Code, w.Body.String())
	}
	st := do(t, s, req{path: "/api/state"}).Body.String()
	if !strings.Contains(st, `"live":false`) || !strings.Contains(st, `"loaded":true`) {
		t.Errorf("state after the session expired: %s", st)
	}
	if w := do(t, s, req{method: http.MethodPost, path: "/api/refresh"}); w.Code != http.StatusConflict {
		t.Errorf("second refresh: %d %s", w.Code, w.Body.String())
	}
}

// closerExt is an extension with a Close that records whether it still had
// time left when it was called.
type closerExt struct {
	*fakeExt
	timeLeft chan bool
}

func (e closerExt) Close(ctx context.Context) { e.timeLeft <- ctx.Err() == nil }

// At shutdown, a vCenter that stopped answering gets logoutTimeout to log
// out, not the whole shutdown budget: the edition's extension still has
// time to close (Pro finishes saving scans there).
func TestShutdownLeavesTheExtensionTimeToClose(t *testing.T) {
	shortLogout(t)
	sess, p := startStallingSim(t)
	ext := closerExt{&fakeExt{}, make(chan bool, 1)}
	s := newExtServer(t, ext)
	s.load(&inventory.Inventory{Source: inventory.Source{Server: "vc"}}, sess)
	p.stall.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	within(t, "shutdown", func() { s.Shutdown(ctx) })
	if !<-ext.timeLeft {
		t.Error("the extension's Close got no time: logging out used it all")
	}
}
