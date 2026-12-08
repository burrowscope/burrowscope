// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/burrowscope/burrowscope/edition"
)

// Endpoints about BurrowScope itself rather than the scan: the live log,
// the page's heartbeat and Quit. Without a terminal (the Windows app) they
// are the only way to see what it is doing and to stop it.

const maxLogPage = 1000

// quietPaths are polled by the page; logging them would flood the log
// that /api/logs shows.
var quietPaths = map[string]bool{"/api/logs": true, "/api/ping": true}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	// A network service's log holds what writeConnectError keeps from
	// users ("connection refused" for any address typed), other users'
	// addresses and vCenter usernames: it stays in the service's own log
	// (stdout, the journal, service.log), and serverLog tells the page so.
	if s.logins != nil {
		writeJSON(w, http.StatusOK, map[string]any{"entries": []any{}, "last": 0, "serverLog": true})
		return
	}
	if s.logs == nil {
		writeJSON(w, http.StatusOK, map[string]any{"entries": []any{}, "last": 0})
		return
	}
	after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
	entries, last := s.logs.Since(after, maxLogPage)
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries, "last": last})
}

// handlePing is the open page's heartbeat; tokenGuard records the time.
func (s *Server) handlePing(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleQuit(w http.ResponseWriter, _ *http.Request) {
	if s.logins != nil {
		writeError(w, http.StatusForbidden, "a network service can't be quit from the browser; stop the service on the server")
		return
	}
	if s.onQuit == nil {
		writeError(w, http.StatusNotImplemented, "quit is not available")
		return
	}
	s.log.Info("quit requested from the browser")
	w.WriteHeader(http.StatusAccepted)
	// Through ResponseController: the access log wraps w, and only offers
	// Unwrap, so a plain http.Flusher check would never flush.
	_ = http.NewResponseController(w).Flush()
	go s.onQuit()
}

// WatchIdle calls quit once no signed-in page has been heard from for idle
// (the page pings every 30 s), unless a scan or datastore listing is
// running. It returns when ctx ends. Used when there is no terminal to
// press Ctrl+C in.
//
// It needs two stale checks in a row: after the computer wakes from sleep
// the first check can run before the page has had a chance to ping.
func (s *Server) WatchIdle(ctx context.Context, idle time.Duration, quit func()) {
	check := min(idle/4, 30*time.Second)
	t := time.NewTicker(check)
	defer t.Stop()
	strikes := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.mu.RLock()
			listing := s.pending != nil
			s.mu.RUnlock()
			since := s.now().Sub(time.Unix(0, s.lastSeen.Load()))
			keep := false
			if k, ok := s.edition.Ext.(edition.KeepAliver); ok {
				keep = k.KeepRunning()
			}
			if s.busy.Load() || listing || keep || since <= idle {
				strikes = 0
				continue
			}
			if strikes++; strikes < 2 {
				continue
			}
			s.log.Info("no open BurrowScope page; quitting", "idle", since.Round(time.Second))
			quit()
			return
		}
	}
}
