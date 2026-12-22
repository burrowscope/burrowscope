// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"

	"github.com/burrowscope/burrowscope/internal/prefs"
)

// maxPrefsBody bounds a preferences update: five server + username pairs
// are about 2.6 KB, more with escapes.
const maxPrefsBody = 16 << 10

// prefsUpdate is a POST /api/prefs body: each field present replaces the
// saved one. Nothing else is accepted, so nothing else can be stored.
type prefsUpdate struct {
	Theme  *string         `json:"theme"`
	Recent *[]prefs.Recent `json:"recent"`
	// UpdateCheck turns the weekly update check on or off.
	UpdateCheck *bool `json:"updateCheck"`
}

// getPrefs is the saved preferences; a file that can't be read gives the
// defaults (and a warning in the log).
func (s *Server) getPrefs() prefs.Prefs {
	p, err := s.prefs.Get()
	if err != nil {
		s.log.Warn("could not read the preferences file", "err", err)
	}
	return p
}

func (s *Server) handlePrefs(w http.ResponseWriter, _ *http.Request) {
	if s.prefs == nil {
		writeError(w, http.StatusNotFound, "preferences are kept by the browser here")
		return
	}
	writeJSON(w, http.StatusOK, s.getPrefs())
}

func (s *Server) handleSetPrefs(w http.ResponseWriter, r *http.Request) {
	if s.prefs == nil {
		writeError(w, http.StatusNotFound, "preferences are kept by the browser here")
		return
	}
	var u prefsUpdate
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPrefsBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&u); err != nil {
		if tooBig := (*http.MaxBytesError)(nil); errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			writeError(w, http.StatusBadRequest, "preferences must be a theme, a Recent list of server and username, and the update check (true or false)")
		}
		return
	}
	if u.Theme != nil && !prefs.ValidTheme(*u.Theme) {
		writeError(w, http.StatusBadRequest, "unknown theme")
		return
	}
	if u.Recent != nil {
		if len(*u.Recent) > prefs.MaxRecent {
			writeError(w, http.StatusBadRequest, "too many Recent connections")
			return
		}
		for _, e := range *u.Recent {
			if !prefs.ValidRecent(e) {
				writeError(w, http.StatusBadRequest, "a Recent connection is not a server and username")
				return
			}
		}
	}
	// The file and the running check change together: two pages saving at
	// once can't leave the file saying one thing and the check another.
	s.prefsMu.Lock()
	defer s.prefsMu.Unlock()
	err := s.prefs.Update(func(p *prefs.Prefs) {
		if u.Theme != nil {
			p.Theme = *u.Theme
		}
		if u.Recent != nil {
			p.Recent = append([]prefs.Recent{}, *u.Recent...)
		}
		if u.UpdateCheck != nil {
			p.UpdateCheck = *u.UpdateCheck
		}
	})
	if err != nil {
		s.log.Warn("could not save the preferences", "err", err)
		writeError(w, http.StatusInternalServerError, "could not save the preferences")
		return
	}
	if u.UpdateCheck != nil && s.update != nil {
		s.update.SetEnabled(*u.UpdateCheck)
	}
	writeJSON(w, http.StatusOK, s.getPrefs())
}

// handleIndex serves the app's page with the saved theme on <html>, so the
// first paint has it: attributes only, from a fixed set, so the CSP
// (no inline script or style) is unchanged. data-prefs="server" tells the
// page, before it has the token, that BurrowScope keeps them. The page
// needs no token, so only the theme is put in it, never Recent.
func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	page, err := fs.ReadFile(s.static, "index.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	attrs := ` data-prefs="server"`
	switch s.getPrefs().Theme {
	case "light":
		attrs += ` data-theme="light"`
	case "dark":
		attrs += ` data-theme="dark"`
	}
	page = bytes.Replace(page, []byte(`<html lang="en">`), []byte(`<html lang="en"`+attrs+`>`), 1)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(page)
}
