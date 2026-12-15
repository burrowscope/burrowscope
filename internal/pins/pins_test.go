// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package pins

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

var (
	fpA = strings.Repeat("AB:", 31) + "AB"
	fpB = strings.Repeat("CD:", 31) + "CD"
)

func valid(fp string) bool { return len(fp) == 95 }

func newStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cfg", "burrowscope", "pins.json")
	return Open(path, valid), path
}

func TestSetThenGet(t *testing.T) {
	s, path := newStore(t)
	if fp, err := s.Get("vc:443"); fp != "" || err != nil {
		t.Fatalf("empty store: %q %v", fp, err)
	}
	if err := s.Set("vc:443", fpA); err != nil {
		t.Fatal(err)
	}
	// Another store on the same file (another run) sees it.
	if fp, err := Open(path, valid).Get("vc:443"); fp != fpA || err != nil {
		t.Errorf("Get = %q %v", fp, err)
	}
	if err := s.Set("vc:443", fpB); err != nil {
		t.Fatal(err)
	}
	if fp, _ := s.Get("vc:443"); fp != fpB {
		t.Errorf("replaced pin = %q", fp)
	}
	if fp, _ := s.Get("other:443"); fp != "" {
		t.Errorf("other server = %q", fp)
	}
}

// Deleting the file forgets every pin, without restarting.
func TestDeletingTheFileForgets(t *testing.T) {
	s, path := newStore(t)
	if err := s.Set("vc:443", fpA); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if fp, err := s.Get("vc:443"); fp != "" || err != nil {
		t.Errorf("after deleting the file: %q %v", fp, err)
	}
}

func TestFileAndFolderArePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	s, path := newStore(t)
	if err := s.Set("vc:443", fpA); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode %v, want 0600", fi.Mode().Perm())
	}
	di, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if di.Mode().Perm() != 0o700 {
		t.Errorf("folder mode %v, want 0700", di.Mode().Perm())
	}
}

// The file is replaced by a rename, never rewritten in place, and no
// temporary file is left behind.
func TestWriteIsAtomic(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file identity after rename")
	}
	s, path := newStore(t)
	if err := s.Set("vc:443", fpA); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set("vc2:443", fpB); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, after) {
		t.Error("the file was rewritten in place, not replaced")
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("folder holds %d files, want only pins.json", len(entries))
	}
}

// A corrupt file has no pins and is replaced at the next Set; entries that
// are not well formed are ignored.
func TestCorruptFile(t *testing.T) {
	s, path := newStore(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if fp, err := s.Get("vc:443"); fp != "" || err == nil {
		t.Errorf("corrupt file: %q %v", fp, err)
	}
	if err := s.Set("vc:443", fpA); err != nil {
		t.Fatal(err)
	}
	if fp, err := s.Get("vc:443"); fp != fpA || err != nil {
		t.Errorf("after Set: %q %v", fp, err)
	}

	bad := `{"version":1,"pins":{"vc:443":"nope","":"` + fpA + `","ok:443":"` + fpB + `"}}`
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if fp, _ := s.Get("vc:443"); fp != "" {
		t.Errorf("malformed fingerprint used: %q", fp)
	}
	if fp, _ := s.Get("ok:443"); fp != fpB {
		t.Errorf("good entry next to bad ones: %q", fp)
	}
}

func TestCaps(t *testing.T) {
	s, path := newStore(t)
	if err := s.Set(strings.Repeat("a", maxKeyLen+1), fpA); err == nil {
		t.Error("overlong key saved")
	}
	if err := s.Set("vc:443", "AB"); err == nil {
		t.Error("malformed fingerprint saved")
	}

	// A file over the size cap is not read.
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	// Valid JSON, padded: what is read up to the cap would still parse.
	huge := `{"version":1,"pins":{"vc:443":"` + fpA + `"}}` + strings.Repeat(" ", maxFileBytes)
	if err := os.WriteFile(path, []byte(huge), 0o600); err != nil {
		t.Fatal(err)
	}
	if fp, err := s.Get("vc:443"); fp != "" || err == nil {
		t.Errorf("oversized file read: %q %v", fp, err)
	}

	// At MaxEntries a new server isn't saved, but a pinned one can change.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	mem := Open("", valid)
	for i := range MaxEntries {
		if err := mem.Set(fmt.Sprintf("vc%d:443", i), fpA); err != nil {
			t.Fatal(err)
		}
	}
	if err := mem.Set("one-more:443", fpA); !errors.Is(err, ErrFull) {
		t.Errorf("past the cap: %v", err)
	}
	if err := mem.Set("vc0:443", fpB); err != nil {
		t.Errorf("replacing at the cap: %v", err)
	}
}

// Without a path pins are kept for this run only, and nothing is written.
func TestMemoryOnly(t *testing.T) {
	s := Open("", valid)
	if err := s.Set("vc:443", fpA); err != nil {
		t.Fatal(err)
	}
	if fp, _ := s.Get("vc:443"); fp != fpA {
		t.Errorf("Get = %q", fp)
	}
	if s.Path() != "" {
		t.Error("memory store has a path")
	}
}

// A file that can't be read right now (locked, no permission) is not
// replaced: its other pins would be lost.
func TestUnreadableFileIsNotReplaced(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permissions and a non-root user")
	}
	s, path := newStore(t)
	if err := s.Set("vc:443", fpA); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.Set("vc2:443", fpB); err == nil {
		t.Error("Set replaced a file it couldn't read")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if fp, err := s.Get("vc:443"); fp != fpA || err != nil {
		t.Errorf("the old pin: %q %v", fp, err)
	}
}
