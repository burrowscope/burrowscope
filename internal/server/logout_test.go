// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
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
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the user left: the scan fails at once
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://"+testHost+"/api/connect", nil)
	w := httptest.NewRecorder()
	within(t, "failed scan", func() {
		s.collect(w, r, func(context.Context) (*vsphere.Session, error) {
			p.stall.Store(true)
			return sess, nil
		}, false)
	})
	if w.Code != http.StatusBadGateway || s.busy.Load() {
		t.Errorf("failed scan: %d %s, busy %v", w.Code, w.Body.String(), s.busy.Load())
	}
}
