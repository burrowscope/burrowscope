// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build unix

package prefs

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO in place of the file is not opened (that would block every
// request reading the preferences); it is replaced at the next Update.
func TestFIFOIsNotOpened(t *testing.T) {
	s, path := newStore(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skip("mkfifo:", err)
	}
	done := make(chan error, 1)
	go func() { _, err := s.Get(); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("Get of a FIFO: no error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Get blocked on a FIFO")
	}
	if err := s.Update(func(p *Prefs) { p.Theme = "dark" }); err != nil {
		t.Fatal(err)
	}
	if p, err := s.Get(); err != nil || p.Theme != "dark" {
		t.Errorf("after Update: %+v %v", p, err)
	}
}
