// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseModules(t *testing.T) {
	mods, err := parseModules("a.example/x\tv1.0.0\t/m/x\r\n\nb.example/y\tv0.2.0\t/m/y\n")
	if err != nil || len(mods) != 2 || mods[1] != (module{"b.example/y", "v0.2.0", "/m/y"}) {
		t.Fatalf("parseModules: %+v %v", mods, err)
	}
	for _, bad := range []string{"only\ttwo\n", "\tv1\t/dir\n", "p\tv1\t\n"} {
		if _, err := parseModules(bad); err == nil {
			t.Errorf("parseModules(%q): no error", bad)
		}
	}
}

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRender(t *testing.T) {
	goroot, a, b := t.TempDir(), t.TempDir(), t.TempDir()
	writeFiles(t, goroot, map[string]string{"LICENSE": "Go license\n"})
	writeFiles(t, a, map[string]string{"LICENSE": "MIT A\r\n", "main.go": "package a", "LICENSE.go": "not a license"})
	writeFiles(t, b, map[string]string{"LICENSE.txt": "Apache B", "NOTICE": "Notice B"})
	got, err := render("Header\r\n\r\n", goroot, "go1.99", []module{{"a.example/a", "v1.0.0", a}, {"b.example/b", "v2.0.0", b}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Header\n\n\n=====",
		"Go (go1.99: the standard library and runtime)\nhttps://go.dev\n",
		"\nGo license\n",
		"a.example/a v1.0.0\nhttps://a.example/a\n",
		"\nMIT A\n", // CRLF made LF
		"b.example/b v2.0.0",
		"--- LICENSE.txt ---\n\nApache B\n",
		"--- NOTICE ---\n\nNotice B\n", // NOTICE files are carried too (Apache-2.0 4(d))
	} {
		if !strings.Contains(got, want) {
			t.Errorf("render lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "not a license") || strings.Contains(got, "package a") {
		t.Errorf("render took a file that is not a license:\n%s", got)
	}
	// A module with no license file is an error, not a silent gap.
	if _, err := render("H", goroot, "go1.99", []module{{"c.example/c", "v1", t.TempDir()}}); err == nil || !strings.Contains(err.Error(), "no license file") {
		t.Errorf("a module with no license: %v", err)
	}
}

// The committed notices are what the generator writes now: the same check
// as `make notices-check`, so `go test` catches a stale file too.
func TestCommittedNoticesAreCurrent(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go list for three platforms")
	}
	root := filepath.Join("..", "..")
	t.Chdir(root)
	if err := run("./cmd/burrowscope", "notices/header.txt", "notices/THIRD_PARTY_NOTICES.txt", true, nil); err != nil {
		t.Fatal(err)
	}
}
