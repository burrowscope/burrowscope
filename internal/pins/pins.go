// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package pins keeps the certificates the user trusted, by SHA-256
// fingerprint per vCenter (host:port), in a private file in the user's
// config folder. The browser can't plant one: only the server writes the
// file, after the user confirmed a certificate it was just shown (see
// docs/security.md).
package pins

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

const (
	// MaxEntries bounds the servers kept; past it a new pin isn't saved.
	MaxEntries = 1000
	// maxFileBytes bounds the file read, so a huge file can't use up memory.
	maxFileBytes = 1 << 20
	maxKeyLen    = 300
)

// ErrFull is returned by Set when MaxEntries servers are pinned already.
var ErrFull = errors.New("too many trusted certificates are saved; remove some from the file")

// corruptError is a file that was read but is not a pins file (or is too
// large): Set may replace it. Any other read error keeps it as it is.
type corruptError struct{ error }

// fileFormat is the file's content.
type fileFormat struct {
	Version int               `json:"version"`
	Pins    map[string]string `json:"pins"` // host:port → "AB:CD:…"
}

// Store is the pins file, or pins kept in memory only when it has no path
// (e.g. a container with a read-only file system). Each call reads the
// file afresh, so deleting it (or a line of it) takes effect at once.
type Store struct {
	path  string
	valid func(fp string) bool
	mu    sync.Mutex
	mem   map[string]string // when path is ""
}

// Open is the store at path, created when first written. valid says
// whether a stored fingerprint is well formed; entries that are not are
// ignored. An empty path keeps pins in memory, for this run only.
func Open(path string, valid func(fp string) bool) *Store {
	return &Store{path: path, valid: valid, mem: map[string]string{}}
}

// DefaultPath is <user config dir>/burrowscope/pins.json.
func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "burrowscope", "pins.json"), nil
}

// Path is the file the pins are kept in; "" when in memory.
func (s *Store) Path() string { return s.path }

// Get returns the pin for key, or "". A missing, unreadable or corrupt
// file has no pins (the error says why, for the log).
func (s *Store) Get(key string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.load()
	return m[key], err
}

// Set pins fp for key and saves the file. A corrupt file is replaced; one
// that can't be read is left alone, and Set fails.
func (s *Store) Set(key, fp string) error {
	if key == "" || len(key) > maxKeyLen || !s.valid(fp) {
		return fmt.Errorf("not a server and fingerprint: %q", key)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.load()
	if err != nil && !errors.As(err, new(corruptError)) {
		return err // can't be read now (e.g. locked): don't lose its pins
	}
	if _, ok := m[key]; !ok && len(m) >= MaxEntries {
		return ErrFull
	}
	m[key] = fp
	if s.path == "" {
		s.mem = m
		return nil
	}
	return s.write(m)
}

// load reads the pins; on error it returns those it has (none).
func (s *Store) load() (map[string]string, error) {
	m := map[string]string{}
	if s.path == "" {
		for k, v := range s.mem {
			m[k] = v
		}
		return m, nil
	}
	// Only a regular file (or a link to one) is opened: opening a FIFO
	// would block, and with it every connect that reads the pins.
	fi, err := os.Stat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return m, err
	}
	if !fi.Mode().IsRegular() {
		return m, corruptError{fmt.Errorf("%s is not a regular file; ignored", s.path)}
	}
	f, err := os.Open(s.path)
	if err != nil {
		return m, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return m, err
	}
	if len(b) > maxFileBytes {
		return m, corruptError{fmt.Errorf("%s is larger than %d bytes; ignored", s.path, maxFileBytes)}
	}
	var ff fileFormat
	if err := json.Unmarshal(b, &ff); err != nil {
		return m, corruptError{fmt.Errorf("%s is not valid; ignored: %w", s.path, err)}
	}
	for k, v := range ff.Pins {
		if len(m) >= MaxEntries {
			break
		}
		if k != "" && len(k) <= maxKeyLen && s.valid(v) {
			m[k] = v
		}
	}
	return m, nil
}

// write replaces the file atomically: a temporary file in the same folder,
// private to the user, renamed over the old one. The folder is private too.
func (s *Store) write(m map[string]string) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(fileFormat{Version: 1, Pins: m}, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".pins-*.tmp") // created 0600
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
