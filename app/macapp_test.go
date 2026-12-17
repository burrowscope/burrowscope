// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package app

import (
	"errors"
	"slices"
	"testing"
)

func TestReopenInTerminal(t *testing.T) {
	const bundled = "/Applications/BurrowScope.app/Contents/MacOS/BurrowScope"
	for _, c := range []struct {
		name   string
		goos   string
		args   []string
		exe    string
		tty    bool
		openFn error
		want   bool
		err    bool
	}{
		{name: "opened from Finder", goos: "darwin", exe: bundled, want: true},
		{name: "open fails", goos: "darwin", exe: bundled, openFn: errors.New("no Terminal"), want: true, err: true},
		{name: "already in a terminal", goos: "darwin", exe: bundled, tty: true},
		{name: "run with flags", goos: "darwin", exe: bundled, args: []string{"-no-browser"}},
		{name: "not in an app bundle", goos: "darwin", exe: "/usr/local/bin/burrowscope"},
		{name: "not macOS", goos: "linux", exe: bundled},
	} {
		t.Run(c.name, func(t *testing.T) {
			var opened []string
			exe, tty, open := executable, stdinIsTerminal, openInTerminal
			t.Cleanup(func() { executable, stdinIsTerminal, openInTerminal = exe, tty, open })
			executable = func() (string, error) { return c.exe, nil }
			stdinIsTerminal = func() bool { return c.tty }
			openInTerminal = func(p string) error { opened = append(opened, p); return c.openFn }

			got, err := reopenInTerminal(c.goos, c.args)
			if got != c.want || (err != nil) != c.err {
				t.Fatalf("reopenInTerminal = %v, %v; want %v, error %v", got, err, c.want, c.err)
			}
			if want := map[bool][]string{true: {bundled}}[c.want]; !slices.Equal(opened, want) {
				t.Errorf("opened %q, want %q", opened, want)
			}
		})
	}
}

func TestReopenInTerminalWithoutExecutable(t *testing.T) {
	exe, tty := executable, stdinIsTerminal
	t.Cleanup(func() { executable, stdinIsTerminal = exe, tty })
	executable = func() (string, error) { return "", errors.New("unknown") }
	stdinIsTerminal = func() bool { return false }
	if got, err := reopenInTerminal("darwin", nil); got || err != nil {
		t.Errorf("no executable path: %v, %v; want false, nil", got, err)
	}
}

func TestWithoutPSN(t *testing.T) {
	got := withoutPSN([]string{"-psn_0_12345", "-demo"})
	if !slices.Equal(got, []string{"-demo"}) {
		t.Errorf("withoutPSN = %q", got)
	}
	if got := withoutPSN(nil); len(got) != 0 {
		t.Errorf("withoutPSN(nil) = %q", got)
	}
}
