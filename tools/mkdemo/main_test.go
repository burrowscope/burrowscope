// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunBuildsSite(t *testing.T) {
	out := filepath.Join(t.TempDir(), "demo-site")
	var stdout bytes.Buffer
	if err := run([]string{"-out", out, "-link", "https://burrowscope.com/", "-pro-demo", "pro/"}, &stdout); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stdout.String(), "demo site: "+out+" (") {
		t.Errorf("output %q", stdout.String())
	}
	for _, f := range []string{"index.html", "demo.js", "demo-data.json"} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Error(err)
		}
	}
	// -pro-demo shows the Free | Pro switch, pointing at the given folder.
	var d struct {
		Switch *struct{ Free, Pro, Current string } `json:"switch"`
	}
	b, _ := os.ReadFile(filepath.Join(out, "demo-data.json"))
	if err := json.Unmarshal(b, &d); err != nil || d.Switch == nil || d.Switch.Pro != "pro/" || d.Switch.Current != "free" {
		t.Errorf("switch: %v %+v", err, d.Switch)
	}
}

func TestRunRefuses(t *testing.T) {
	dir := t.TempDir()
	for name, args := range map[string][]string{
		"http link":          {"-out", filepath.Join(dir, "a"), "-link", "http://burrowscope.com/"},
		"non-loopback serve": {"-out", filepath.Join(dir, "b"), "-link", "https://burrowscope.com/", "-serve", "0.0.0.0:7650"},
		"serve without port": {"-out", filepath.Join(dir, "c"), "-link", "https://burrowscope.com/", "-serve", "127.0.0.1"},
	} {
		var stdout bytes.Buffer
		err := run(args, &stdout)
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		if strings.Contains(name, "serve") && (!strings.Contains(err.Error(), "loopback") || strings.Contains(stdout.String(), "serving")) {
			t.Errorf("%s: %v (output %q)", name, err, stdout.String())
		}
	}
}

// -serve with a port already taken reports the listen error rather than
// hanging, after saying where it would serve.
func TestRunServeAddressInUse(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	addr := l.Addr().String()
	var stdout bytes.Buffer
	err = run([]string{"-out", filepath.Join(t.TempDir(), "site"), "-link", "https://burrowscope.com/", "-serve", addr}, &stdout)
	if err == nil || !strings.Contains(stdout.String(), "serving it at http://"+addr+"/") {
		t.Errorf("err %v, output %q", err, stdout.String())
	}
}
