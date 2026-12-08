// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package browser

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestValidate(t *testing.T) {
	ok := []string{"http://127.0.0.1:7600/", "http://localhost:7600/auth?token=abc", "http://[::1]:7600/"}
	for _, u := range ok {
		if err := validate(u); err != nil {
			t.Errorf("validate(%q) = %v", u, err)
		}
	}
	bad := []string{
		"file:///etc/passwd", "javascript:alert(1)", "http://example.com/", "http://user@127.0.0.1/",
		"ms-settings:", "\\\\server\\share", "http://127.0.0.1.evil.com/", "calc.exe",
	}
	for _, u := range bad {
		if err := validate(u); err == nil {
			t.Errorf("validate(%q) accepted", u)
		}
	}
}

func TestLauncherPerOS(t *testing.T) {
	t.Setenv("SystemRoot", "")
	for goos, want := range map[string]string{"darwin": "/usr/bin/open", "windows": `C:\Windows\System32\rundll32.exe`} {
		name, _, err := launcher(goos)
		if err != nil || name != want {
			t.Errorf("launcher(%q) = %q, %v; want %q", goos, name, err, want)
		}
	}
}

// fakeOS points the launcher lookups at test doubles: found maps a
// launcher name to the path lookPath returns, release is the kernel
// release text, and rundll32 the path WSL's launcher is looked for at.
func fakeOS(t *testing.T, found map[string]string, release, rundll32 string) {
	t.Helper()
	dir := t.TempDir()
	rel := filepath.Join(dir, "osrelease")
	if err := os.WriteFile(rel, []byte(release), 0o600); err != nil {
		t.Fatal(err)
	}
	oldLook, oldRel, oldRun := lookPath, osRelease, wslRundll32
	t.Cleanup(func() { lookPath, osRelease, wslRundll32 = oldLook, oldRel, oldRun })
	lookPath = func(name string) (string, error) {
		if p, ok := found[name]; ok {
			return p, nil
		}
		return "", exec.ErrNotFound
	}
	osRelease, wslRundll32 = rel, rundll32
}

func TestLauncherLinux(t *testing.T) {
	dir := t.TempDir()
	rundll32 := filepath.Join(dir, "rundll32.exe")
	if err := os.WriteFile(rundll32, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		found   map[string]string
		release string
		want    string
		args    []string
	}{
		{"xdg-open first", map[string]string{"xdg-open": "/x/xdg-open", "wslview": "/x/wslview"}, "6.1-microsoft-standard-WSL2", "/x/xdg-open", nil},
		{"wslview", map[string]string{"wslview": "/x/wslview"}, "6.1-microsoft-standard-WSL2", "/x/wslview", nil},
		{"WSL rundll32 by absolute path", nil, "6.1.0-Microsoft-standard-WSL2", rundll32, []string{"url.dll,FileProtocolHandler"}},
	}
	for _, c := range cases {
		fakeOS(t, c.found, c.release, rundll32)
		name, args, err := launcher("linux")
		if err != nil || name != c.want || !slices.Equal(args, c.args) {
			t.Errorf("%s: launcher = %q %q, %v; want %q %q", c.name, name, args, err, c.want, c.args)
		}
	}
}

func TestLauncherNoneFound(t *testing.T) {
	for _, c := range []struct{ release, rundll32 string }{
		{"6.8.0-generic", "/nonexistent"},                      // plain Linux, no xdg-open
		{"6.1-microsoft-standard-WSL2", "/nonexistent/rundll"}, // WSL without Windows' rundll32
	} {
		fakeOS(t, nil, c.release, c.rundll32)
		if _, _, err := launcher("linux"); err == nil || !strings.Contains(err.Error(), "no launcher found (install xdg-utils)") {
			t.Errorf("%q: launcher err = %v", c.release, err)
		}
	}
}

func TestLauncherWindowsSystemRoot(t *testing.T) {
	t.Setenv("SystemRoot", `D:\Win`)
	if name, args, _ := launcher("windows"); name != `D:\Win\System32\rundll32.exe` || !slices.Equal(args, []string{"url.dll,FileProtocolHandler"}) {
		t.Errorf("launcher(windows) = %q %q", name, args)
	}
}

// fakeLauncherOS skips where launcher ignores lookPath and would run the
// real /usr/bin/open or rundll32.
func fakeLauncherOS(t *testing.T) {
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		t.Skip("the launcher is fixed on " + runtime.GOOS + "; testing Open would open a real browser")
	}
}

// Open hands the URL to the launcher as one argument, with no shell in
// between: the fake launcher records exactly what it was given.
func TestOpenRunsLauncher(t *testing.T) {
	fakeLauncherOS(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "args")
	script := filepath.Join(dir, "xdg-open")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf '%s|' \"$@\" > \""+out+".tmp\" && mv \""+out+".tmp\" \""+out+"\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	fakeOS(t, map[string]string{"xdg-open": script}, "6.8.0-generic", "/nonexistent")
	u := "http://127.0.0.1:7600/#boot=a;b$(touch x)&c"
	if err := Open(t.Context(), u); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		b, err := os.ReadFile(out)
		if err == nil {
			if got := string(b); got != u+"|" {
				t.Errorf("launcher got %q, want %q", got, u+"|")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the launcher did not run")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Stat(filepath.Join(dir, "x")); err == nil {
		t.Error("a shell interpreted the URL")
	}
}

func TestOpenRefusals(t *testing.T) {
	fakeLauncherOS(t)
	fakeOS(t, nil, "6.8.0-generic", "/nonexistent")
	if err := Open(t.Context(), "http://example.com/"); !errors.Is(err, ErrUnsupportedURL) {
		t.Errorf("non-loopback URL: %v", err)
	}
	if err := Open(t.Context(), "http://127.0.0.1/"); err == nil || !strings.Contains(err.Error(), "no launcher found") {
		t.Errorf("no launcher: %v", err)
	}
	fakeOS(t, map[string]string{"xdg-open": filepath.Join(t.TempDir(), "missing")}, "6.8.0-generic", "/nonexistent")
	if err := Open(t.Context(), "http://127.0.0.1/"); err == nil || !strings.Contains(err.Error(), "start ") {
		t.Errorf("launcher that won't start: %v", err)
	}
}
