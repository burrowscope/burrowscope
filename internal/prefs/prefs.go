// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package prefs keeps the app's preferences (the theme, the Recent
// connections: server and username only, and the opt-in weekly update
// check with its last result) in a private file in the user's
// config folder, next to the pins file. Local mode uses it because its
// port, and with it the browser's storage, changes every run. Nothing
// secret goes in it: no password, no certificate (see docs/security.md).
package prefs

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/burrowscope/burrowscope/internal/update"
	"github.com/burrowscope/burrowscope/internal/vsphere"
)

const (
	// MaxRecent bounds the Recent connections kept.
	MaxRecent = 5
	// maxFileBytes bounds the file read; a valid file is far smaller.
	maxFileBytes = 64 << 10
	// maxUsername is vsphere.Connect's limit, and the connect form's.
	maxUsername = 256
)

// Themes are the app's theme choices; "system" follows the OS.
var Themes = []string{"system", "light", "dark"}

// ErrInvalid is returned by Update for preferences that aren't valid.
var ErrInvalid = errors.New("not valid preferences")

// Recent is a server the user connected to, and as whom.
type Recent struct {
	Server   string `json:"server"`
	Username string `json:"username"`
}

// Prefs are the preferences. Recent is never nil.
type Prefs struct {
	Theme  string   `json:"theme"`
	Recent []Recent `json:"recent"`
	// UpdateCheck turns on the weekly check for a newer version (off
	// unless the user turns it on); Update is its last result.
	UpdateCheck bool         `json:"updateCheck"`
	Update      update.Saved `json:"-"`
}

// fileFormat is the file's content: only these fields are written.
type fileFormat struct {
	Version       int       `json:"version"`
	Theme         string    `json:"theme"`
	Recent        []Recent  `json:"recent"`
	UpdateCheck   bool      `json:"updateCheck,omitempty"`
	UpdateChecked time.Time `json:"updateChecked,omitzero"`
	UpdateLatest  string    `json:"updateLatest,omitempty"`
}

// corruptError is a file that was read but is not a prefs file (or is too
// large): Update may replace it. Any other read error keeps it as it is.
type corruptError struct{ error }

// Store is the prefs file. Each call reads the file afresh, so deleting it
// takes effect at once.
type Store struct {
	path string
	mu   sync.Mutex
}

// Open is the store at path, created when first written.
func Open(path string) *Store { return &Store{path: path} }

// DefaultPath is <user config dir>/burrowscope/prefs.json.
func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "burrowscope", "prefs.json"), nil
}

// Path is the file the preferences are kept in.
func (s *Store) Path() string { return s.path }

// ValidTheme says whether t is one of Themes.
func ValidTheme(t string) bool { return slices.Contains(Themes, t) }

// ValidRecent says whether r is a server the connect form accepts (as
// vsphere.ParseServer does, without surrounding space) and a username of
// at most 256 bytes of text, without surrounding space, control,
// formatting (e.g. a right-to-left override), line or paragraph
// separator, or private-use characters.
func ValidRecent(r Recent) bool {
	if r.Server != strings.TrimSpace(r.Server) {
		return false
	}
	if _, err := vsphere.ParseServer(r.Server); err != nil {
		return false
	}
	u := r.Username
	return u != "" && len(u) <= maxUsername && u == strings.TrimSpace(u) && utf8.ValidString(u) &&
		!strings.ContainsFunc(u, func(c rune) bool {
			return unicode.IsControl(c) || unicode.In(c, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co)
		})
}

func valid(p Prefs) bool {
	return ValidTheme(p.Theme) && len(p.Recent) <= MaxRecent && !slices.ContainsFunc(p.Recent, func(r Recent) bool { return !ValidRecent(r) }) &&
		(p.Update.Latest == "" || update.ValidLatest(p.Update.Latest))
}

// Get returns the preferences: the defaults when the file is missing,
// unreadable or corrupt (the error says why, for the log). Entries that
// aren't valid are left out.
func (s *Store) Get() (Prefs, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

// Update changes the preferences with change and saves them, if the
// result is valid (else ErrInvalid, and nothing is written). A corrupt
// file is replaced; one that can't be read is left alone, and Update fails.
func (s *Store) Update(change func(*Prefs)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.load()
	if err != nil && !errors.As(err, new(corruptError)) {
		return err // can't be read now (e.g. locked): don't lose what it has
	}
	change(&p)
	if !valid(p) {
		return ErrInvalid
	}
	return s.write(p)
}

// load reads the preferences; on error it returns the defaults.
func (s *Store) load() (Prefs, error) {
	p := Prefs{Theme: "system", Recent: []Recent{}}
	// Only a regular file (or a link to one) is opened: opening a FIFO
	// would block, and with it every request that reads the preferences.
	fi, err := os.Stat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	if !fi.Mode().IsRegular() {
		return p, corruptError{fmt.Errorf("%s is not a regular file; ignored", s.path)}
	}
	f, err := os.Open(s.path)
	if err != nil {
		return p, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return p, err
	}
	if len(b) > maxFileBytes {
		return p, corruptError{fmt.Errorf("%s is larger than %d bytes; ignored", s.path, maxFileBytes)}
	}
	var ff fileFormat
	if err := json.Unmarshal(b, &ff); err != nil {
		return p, corruptError{fmt.Errorf("%s is not valid; ignored: %w", s.path, err)}
	}
	if ValidTheme(ff.Theme) {
		p.Theme = ff.Theme
	}
	for _, r := range ff.Recent {
		if len(p.Recent) == MaxRecent {
			break
		}
		if ValidRecent(r) {
			p.Recent = append(p.Recent, r)
		}
	}
	p.UpdateCheck = ff.UpdateCheck
	if update.ValidLatest(ff.UpdateLatest) {
		p.Update = update.Saved{CheckedAt: ff.UpdateChecked, Latest: ff.UpdateLatest}
	}
	return p, nil
}

// write replaces the file atomically: a temporary file in the same folder,
// private to the user, renamed over the old one. The folder is private too.
func (s *Store) write(p Prefs) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(fileFormat{Version: 1, Theme: p.Theme, Recent: p.Recent,
		UpdateCheck: p.UpdateCheck, UpdateChecked: p.Update.CheckedAt, UpdateLatest: p.Update.Latest}, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".prefs-*.tmp") // created 0600
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }() // after a successful rename it is gone already
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, s.path)
}
