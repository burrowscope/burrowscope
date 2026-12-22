// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package prefs

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/burrowscope/burrowscope/internal/update"
)

var vc = Recent{Server: "vc.example.com", Username: "admin@vsphere.local"}

func newStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cfg", "burrowscope", "prefs.json")
	return Open(path), path
}

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSetThenGet(t *testing.T) {
	s, path := newStore(t)
	p, err := s.Get()
	if err != nil || p.Theme != "system" || p.Recent == nil || len(p.Recent) != 0 {
		t.Fatalf("empty store: %+v %v", p, err)
	}
	if err := s.Update(func(p *Prefs) { p.Theme = "dark" }); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(p *Prefs) { p.Recent = []Recent{vc} }); err != nil {
		t.Fatal(err)
	}
	// Another store on the same file (the next run) sees both.
	p, err = Open(path).Get()
	if err != nil || p.Theme != "dark" || len(p.Recent) != 1 || p.Recent[0] != vc {
		t.Errorf("Get = %+v %v", p, err)
	}
}

// Deleting the file forgets everything, without restarting.
func TestDeletingTheFileForgets(t *testing.T) {
	s, path := newStore(t)
	if err := s.Update(func(p *Prefs) { p.Theme, p.Recent = "light", []Recent{vc} }); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if p, err := s.Get(); err != nil || p.Theme != "system" || len(p.Recent) != 0 {
		t.Errorf("after deleting the file: %+v %v", p, err)
	}
}

func TestFileAndFolderArePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	s, path := newStore(t)
	if err := s.Update(func(p *Prefs) { p.Theme = "dark" }); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]os.FileMode{path: 0o600, filepath.Dir(path): 0o700} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s: mode %v, want %v", p, fi.Mode().Perm(), want)
		}
	}
}

func TestWriteIsAtomic(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file identity after rename")
	}
	s, path := newStore(t)
	if err := s.Update(func(p *Prefs) { p.Theme = "dark" }); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(p *Prefs) { p.Theme = "light" }); err != nil {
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
		t.Errorf("folder holds %d files, want only prefs.json", len(entries))
	}
}

// Only the theme and server + username pairs are written: never anything
// else a caller or an old file had (a password, a fingerprint).
func TestOnlyKnownFieldsAreWritten(t *testing.T) {
	s, path := newStore(t)
	writeFile(t, path, `{"version":1,"theme":"dark","password":"pw","recent":[{"server":"vc.example.com","username":"u","fingerprint":"AB:CD"}]}`)
	if err := s.Update(func(p *Prefs) { p.Theme = "light" }); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"password", "pw", "fingerprint", "AB:CD"} {
		if strings.Contains(string(b), bad) {
			t.Errorf("file kept %q:\n%s", bad, b)
		}
	}
	if !strings.Contains(string(b), `"vc.example.com"`) {
		t.Errorf("file lost the Recent entry:\n%s", b)
	}
}

// A corrupt file reads as the defaults and is replaced at the next
// Update; entries that aren't valid are ignored.
func TestCorruptFile(t *testing.T) {
	s, path := newStore(t)
	writeFile(t, path, "{not json")
	if p, err := s.Get(); err == nil || p.Theme != "system" || len(p.Recent) != 0 {
		t.Errorf("corrupt file: %+v %v", p, err)
	}
	if err := s.Update(func(p *Prefs) { p.Theme = "dark" }); err != nil {
		t.Fatal(err)
	}
	if p, err := s.Get(); err != nil || p.Theme != "dark" {
		t.Errorf("after Update: %+v %v", p, err)
	}

	writeFile(t, path, `{"version":1,"theme":"purple","recent":[
		{"server":"bad/server","username":"u"},
		{"server":"vc.example.com","username":""},
		{"server":"vc.example.com","username":"a\u0007b"},
		{"server":"ok.example.com:8443","username":"me"}]}`)
	p, err := s.Get()
	if err != nil || p.Theme != "system" {
		t.Errorf("unknown theme: %+v %v", p, err)
	}
	if len(p.Recent) != 1 || p.Recent[0] != (Recent{Server: "ok.example.com:8443", Username: "me"}) {
		t.Errorf("Recent = %+v, want only the valid entry", p.Recent)
	}
}

func TestCaps(t *testing.T) {
	s, path := newStore(t)
	six := []Recent{}
	for _, h := range []string{"a", "b", "c", "d", "e", "f"} {
		six = append(six, Recent{Server: h + ".example.com", Username: "u"})
	}
	if err := s.Update(func(p *Prefs) { p.Recent = six }); !errors.Is(err, ErrInvalid) {
		t.Errorf("six entries: %v", err)
	}
	if err := s.Update(func(p *Prefs) { p.Theme = "purple" }); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown theme: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused update wrote the file: %v", err)
	}

	// A file with more entries than MaxRecent is read up to it.
	writeFile(t, path, `{"version":1,"recent":[`+strings.Repeat(`{"server":"vc.example.com","username":"u"},`, 9)+`{"server":"vc.example.com","username":"u"}]}`)
	if p, err := s.Get(); err != nil || len(p.Recent) != MaxRecent {
		t.Errorf("long list: %d entries, %v", len(p.Recent), err)
	}

	// A file over the size cap is not read: valid JSON, padded, so what is
	// read up to the cap would still parse.
	writeFile(t, path, `{"version":1,"theme":"dark"}`+strings.Repeat(" ", maxFileBytes))
	if p, err := s.Get(); err == nil || p.Theme != "system" {
		t.Errorf("oversized file read: %+v %v", p, err)
	}
}

func TestValidRecent(t *testing.T) {
	for _, r := range []Recent{
		vc,
		{Server: "10.0.0.1:8443", Username: "root"},
		{Server: "[::1]:443", Username: `DOMAIN\user`},
		{Server: "vc.example.com", Username: strings.Repeat("u", maxUsername)},
	} {
		if !ValidRecent(r) {
			t.Errorf("refused %+v", r)
		}
	}
	for _, r := range []Recent{
		{Server: "", Username: "u"},
		{Server: " vc.example.com", Username: "u"},
		{Server: "https://vc.example.com", Username: "u"},
		{Server: "vc.example.com/sdk", Username: "u"},
		{Server: "user@vc.example.com", Username: "u"},
		{Server: "vc.example.com:99999", Username: "u"},
		{Server: "<script>.example.com", Username: "u"},
		{Server: strings.Repeat("a", 64) + ".com", Username: "u"},
		{Server: strings.Repeat("a.", 140) + "com", Username: "u"},
		{Server: "vc.example.com", Username: ""},
		{Server: "vc.example.com", Username: " u"},
		{Server: "vc.example.com", Username: "u\n"},
		{Server: "vc.example.com", Username: "a\x00b"},
		{Server: "vc.example.com", Username: "a\u202eb"},
		{Server: "vc.example.com", Username: "a\u2028b"},
		{Server: "vc.example.com", Username: "a\u2029b"},
		{Server: "vc.example.com", Username: "a\ue000b"},
		{Server: "vc.example.com", Username: "\xff"},
		{Server: "vc.example.com", Username: strings.Repeat("u", maxUsername+1)},
	} {
		if ValidRecent(r) {
			t.Errorf("accepted %+v", r)
		}
	}
}

// A file that can't be read right now (locked, no permission) is not
// replaced: its contents would be lost.
func TestUnreadableFileIsNotReplaced(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permissions and a non-root user")
	}
	s, path := newStore(t)
	if err := s.Update(func(p *Prefs) { p.Theme, p.Recent = "dark", []Recent{vc} }); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(); err == nil {
		t.Error("Get of an unreadable file: no error")
	}
	if err := s.Update(func(p *Prefs) { p.Theme = "light" }); err == nil {
		t.Error("Update replaced a file it couldn't read")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if p, err := s.Get(); err != nil || p.Theme != "dark" || len(p.Recent) != 1 {
		t.Errorf("the old prefs: %+v %v", p, err)
	}
}

// The update check's on/off and last result are kept; a saved version
// that isn't one is dropped on reading.
func TestUpdateCheckIsKept(t *testing.T) {
	s, path := newStore(t)
	when := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	if err := s.Update(func(p *Prefs) {
		p.UpdateCheck = true
		p.Update = update.Saved{CheckedAt: when, Latest: "v1.0.1"}
	}); err != nil {
		t.Fatal(err)
	}
	p, err := Open(path).Get()
	if err != nil || !p.UpdateCheck || p.Update.Latest != "v1.0.1" || !p.Update.CheckedAt.Equal(when) {
		t.Fatalf("read back: %+v %v", p, err)
	}
	if err := s.Update(func(p *Prefs) { p.Update.Latest = "<b>" }); !errors.Is(err, ErrInvalid) {
		t.Errorf("saved a latest that isn't a version: %v", err)
	}
	writeFile(t, path, `{"version":1,"theme":"dark","recent":[],"updateCheck":true,"updateChecked":"2026-12-22T12:00:00Z","updateLatest":"v1.0.1; rm"}`)
	if p, _ := s.Get(); !p.UpdateCheck || p.Update.Latest != "" || p.Theme != "dark" {
		t.Errorf("a bad saved version: %+v", p)
	}
	// Off by default.
	s2, _ := newStore(t)
	if p, _ := s2.Get(); p.UpdateCheck {
		t.Error("the update check is on by default")
	}
}
