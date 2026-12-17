// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package app

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// BurrowScope.app's main executable is the program itself (one Mach-O, so
// it is signed and notarized like any app). Opened from Finder it has no
// terminal, but it prints its private link there and quits with Ctrl+C,
// so it reopens itself in Terminal, which runs it again with one.
var (
	executable      = os.Executable
	stdinIsTerminal = func() bool {
		fi, err := os.Stdin.Stat()
		return err == nil && fi.Mode()&os.ModeCharDevice != 0
	}
	openInTerminal = func(exe string) error {
		// No shell: open(1) by its full path, the program as one argument.
		return exec.Command("/usr/bin/open", "-a", "Terminal", exe).Run() // #nosec G204 -- exe is this program's own path
	}
)

// reopenInTerminal reopens the program in Terminal when it was opened from
// Finder: on macOS, inside an app bundle, with no arguments and no
// terminal. It reports whether it did (then the caller exits).
func reopenInTerminal(goos string, args []string) (bool, error) {
	if goos != "darwin" || len(args) > 0 || stdinIsTerminal() {
		return false, nil
	}
	exe, ok := bundledExecutable()
	if !ok {
		return false, nil
	}
	return true, openInTerminal(exe)
}

// bundledExecutable is the program's path if it is an app bundle's main
// executable. A path it can't learn counts as not: it just runs.
func bundledExecutable() (string, bool) {
	exe, err := executable()
	return exe, err == nil && inAppBundle(exe)
}

// inAppBundle says exe is an app bundle's main executable.
func inAppBundle(exe string) bool {
	return strings.Contains(filepath.ToSlash(exe), ".app/Contents/MacOS/")
}

// withoutPSN drops the -psn_… argument older macOS versions pass to a
// program opened from Finder: it isn't one of BurrowScope's flags.
func withoutPSN(args []string) []string {
	out := args[:0:0]
	for _, a := range args {
		if !strings.HasPrefix(a, "-psn_") {
			out = append(out, a)
		}
	}
	return out
}
