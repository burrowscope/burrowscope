// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/burrowscope/burrowscope/internal/logbuf"

	"github.com/burrowscope/burrowscope/edition"
)

func TestLogsPingAndQuit(t *testing.T) {
	logs := logbuf.New()
	quitCalled := make(chan struct{}, 1)
	s := New(Config{
		Port: testPort, Token: testToken, Static: fstest.MapFS{},
		Log:  slog.New(logs.Handler(slog.NewTextHandler(io.Discard, nil))),
		Logs: logs, OnQuit: func() { quitCalled <- struct{}{} },
	})

	s.log.Debug("collected", "section", "hosts")
	do(t, s, req{path: "/api/state"}) // logged as an http line
	do(t, s, req{path: "/api/logs"})  // polled by the page: not logged
	do(t, s, req{method: http.MethodPost, path: "/api/ping"})

	var page struct {
		Entries []logbuf.Entry
		Last    uint64
	}
	if err := json.Unmarshal(do(t, s, req{path: "/api/logs?after=0"}).Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	var msgs []string
	for _, e := range page.Entries {
		msgs = append(msgs, e.Msg+" "+e.Attrs)
	}
	all := strings.Join(msgs, "\n")
	if !strings.Contains(all, "collected section=hosts") || !strings.Contains(all, "path=/api/state") {
		t.Errorf("log page missing entries:\n%s", all)
	}
	if strings.Contains(all, "/api/logs") || strings.Contains(all, "/api/ping") {
		t.Errorf("polling endpoints were logged:\n%s", all)
	}
	if w := do(t, s, req{path: "/api/logs?after=" + strconv.FormatUint(page.Last, 10)}); !strings.Contains(w.Body.String(), `"entries":[]`) {
		t.Errorf("after last: %s", w.Body.String())
	}

	if w := do(t, s, req{method: http.MethodPost, path: "/api/quit", noAuth: true}); w.Code != http.StatusUnauthorized {
		t.Errorf("quit without token: %d", w.Code)
	}
	if w := do(t, s, req{method: http.MethodPost, path: "/api/quit"}); w.Code != http.StatusAccepted {
		t.Errorf("quit: %d", w.Code)
	}
	select {
	case <-quitCalled:
	case <-time.After(2 * time.Second):
		t.Fatal("OnQuit not called")
	}
}

func TestWatchIdleQuitsOnlyWhenIdleAndNotScanning(t *testing.T) {
	var mu sync.Mutex
	clock := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	advance := func(d time.Duration) { mu.Lock(); clock = clock.Add(d); mu.Unlock() }
	s := New(Config{Port: testPort, Token: testToken, Static: fstest.MapFS{}, Log: slog.New(slog.DiscardHandler), Now: now})

	quit := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.WatchIdle(ctx, 40*time.Millisecond, func() { close(quit) })

	// A page is open: its requests keep resetting the idle clock.
	for range 5 {
		advance(30 * time.Millisecond)
		do(t, s, req{method: http.MethodPost, path: "/api/ping"})
		time.Sleep(15 * time.Millisecond)
	}
	// The page is gone, but a scan is running, then datastores are being
	// listed in the background: stay.
	s.busy.Store(true)
	advance(time.Minute)
	select {
	case <-quit:
		t.Fatal("quit while idle but scanning, or while a page was open")
	case <-time.After(100 * time.Millisecond):
	}
	s.busy.Store(false)
	s.mu.Lock()
	s.pending = []string{"files"}
	s.mu.Unlock()
	select {
	case <-quit:
		t.Fatal("quit while datastore files were being listed")
	case <-time.After(100 * time.Millisecond):
	}
	s.mu.Lock()
	s.pending = nil
	s.mu.Unlock()
	select {
	case <-quit:
	case <-time.After(2 * time.Second):
		t.Fatal("did not quit once idle")
	}
}

// keepExt is an extension that may keep BurrowScope running (schedules).
type keepExt struct {
	fakeExt
	keep atomic.Bool
}

func (k *keepExt) KeepRunning() bool { return k.keep.Load() }

func TestWatchIdleStaysWhileTheEditionNeedsIt(t *testing.T) {
	var mu sync.Mutex
	clock := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	ext := &keepExt{}
	ext.keep.Store(true)
	s := New(Config{Port: testPort, Token: testToken, Static: fstest.MapFS{}, Log: slog.New(slog.DiscardHandler), Now: now,
		Edition: edition.Edition{Name: "Test", Ext: ext}})
	quit := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.WatchIdle(ctx, 40*time.Millisecond, func() { close(quit) })

	mu.Lock()
	clock = clock.Add(time.Hour)
	mu.Unlock()
	select {
	case <-quit:
		t.Fatal("quit while the edition needs to keep running")
	case <-time.After(150 * time.Millisecond):
	}
	ext.keep.Store(false)
	select {
	case <-quit:
	case <-time.After(2 * time.Second):
		t.Fatal("did not quit once the edition let go")
	}
}
