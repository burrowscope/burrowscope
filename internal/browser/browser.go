// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package browser opens a URL in the user's default web browser on macOS,
// Windows and Linux (including WSL).
package browser

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// ErrUnsupportedURL is returned for anything but an http(s) URL to a
// loopback address. The URL is handed to an OS launcher, so only URLs this
// program generated itself are allowed through.
var ErrUnsupportedURL = errors.New("browser: only http(s) loopback URLs may be opened")

// Open launches the default browser on rawURL and returns once the launcher
// has started. It never goes through a shell: arguments are passed directly,
// so no shell metacharacter in the URL can be interpreted.
func Open(ctx context.Context, rawURL string) error {
	if err := validate(rawURL); err != nil {
		return err
	}
	name, args, err := launcher(runtime.GOOS)
	if err != nil {
		return err
	}
	// #nosec G204 -- the command is a fixed per-OS launcher and the only
	// variable argument is a validated loopback URL.
	cmd := exec.CommandContext(ctx, name, append(args, rawURL)...)
	cmd.Stdout, cmd.Stderr = nil, nil
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", name, err)
	}
	go func() { _ = cmd.Wait() }() // reap the launcher; the browser outlives it
	return nil
}

func validate(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return ErrUnsupportedURL
	}
	switch u.Hostname() {
	case "127.0.0.1", "localhost", "::1":
		return nil
	}
	return ErrUnsupportedURL
}

// launcher picks the program that opens a URL in the default browser. It
// gets the one-time launch code, so where the OS fixes the program's
// location (macOS, Windows, WSL's rundll32) it is run by absolute path
// rather than looked up on PATH. xdg-open and wslview live in different
// places per distribution, so they are still found on PATH.
// lookPath, osRelease and wslRundll32 are vars so tests can stand in a
// fake launcher and fake WSL, and never open a real browser.
var (
	lookPath    = exec.LookPath
	osRelease   = "/proc/sys/kernel/osrelease"
	wslRundll32 = "/mnt/c/Windows/System32/rundll32.exe"
)

func launcher(goos string) (string, []string, error) {
	switch goos {
	case "darwin":
		return "/usr/bin/open", nil, nil
	case "windows":
		// rundll32 hands the URL to the registered protocol handler without
		// cmd.exe, whose "start" would interpret & and ^ in the URL.
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		return root + `\System32\rundll32.exe`, []string{"url.dll,FileProtocolHandler"}, nil
	}
	for _, c := range []string{"xdg-open", "wslview"} {
		if p, err := lookPath(c); err == nil {
			return p, nil, nil
		}
	}
	if isWSL() {
		if _, err := os.Stat(wslRundll32); err == nil {
			return wslRundll32, []string{"url.dll,FileProtocolHandler"}, nil
		}
	}
	return "", nil, errors.New("browser: no launcher found (install xdg-utils)")
}

func isWSL() bool {
	b, err := os.ReadFile(osRelease)
	return err == nil && strings.Contains(strings.ToLower(string(b)), "microsoft")
}
