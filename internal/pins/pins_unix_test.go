// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build unix

package pins

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO in place of the file is not opened (that would block every
// connect that reads the pins); it is replaced at the next Set.
func TestFIFOIsNotOpened(t *testing.T) {
	s, path := newStore(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skip("mkfifo:", err)
	}
	done := make(chan error, 1)
	go func() { _, err := s.Get("vc:443"); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("Get of a FIFO: no error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Get blocked on a FIFO")
	}
	if err := s.Set("vc:443", fpA); err != nil {
		t.Fatal(err)
	}
	if fp, err := s.Get("vc:443"); err != nil || fp != fpA {
		t.Errorf("after Set: %q %v", fp, err)
	}
}
