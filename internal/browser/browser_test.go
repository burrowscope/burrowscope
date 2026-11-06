// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

package browser

import "testing"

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
