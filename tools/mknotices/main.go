// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

// Command mknotices writes the third-party notices for a program: the
// license text of every module compiled into it, on Linux, macOS and
// Windows, and of Go itself. The permissive licenses of those modules
// (Apache-2.0, BSD, MIT) let us ship their code only with their notices, so
// the release files and the app carry this text. Standard library only.
//
//	go run ./tools/mknotices -pkg ./cmd/burrowscope -header notices/header.txt -out notices/THIRD_PARTY_NOTICES.txt
//
// With -check it writes nothing and fails if -out is not what it would
// write (`make notices-check`, part of `make check`).
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// module is one module compiled into the program.
type module struct {
	Path, Version, Dir string
}

// platforms are the release targets: a module only one of them links (such
// as golang.org/x/sys/windows) is still in the notices.
var platforms = []string{"linux", "darwin", "windows"}

// licenseFile matches the files that carry a module's license and notices.
var licenseFile = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice)(\.(md|txt))?$`)

func main() {
	pkg := flag.String("pkg", "./cmd/burrowscope", "the program's main package")
	header := flag.String("header", "", "a text file to put first (what the program is and its own license)")
	out := flag.String("out", "", "the notices file to write")
	check := flag.Bool("check", false, "write nothing; fail if -out is out of date")
	var exclude []string
	flag.Func("exclude", "a module to leave out (repeatable), e.g. one with the program's own license", func(s string) error {
		exclude = append(exclude, s)
		return nil
	})
	flag.Parse()
	if *out == "" || *header == "" {
		fmt.Fprintln(os.Stderr, "mknotices: -header and -out are required")
		os.Exit(2)
	}
	if err := run(*pkg, *header, *out, *check, exclude); err != nil {
		fmt.Fprintln(os.Stderr, "mknotices:", err)
		os.Exit(1)
	}
}

func run(pkg, headerFile, out string, check bool, exclude []string) error {
	head, err := os.ReadFile(headerFile) // #nosec G304 -- a path the developer passes
	if err != nil {
		return err
	}
	mods, err := listModules(pkg)
	if err != nil {
		return err
	}
	mods = slices.DeleteFunc(mods, func(m module) bool { return slices.Contains(exclude, m.Path) })
	goroot, goVersion, err := goEnv()
	if err != nil {
		return err
	}
	text, err := render(string(head), goroot, goVersion, mods)
	if err != nil {
		return err
	}
	if check {
		have, err := os.ReadFile(out) // #nosec G304 -- a path the developer passes
		if err != nil {
			return err
		}
		if !bytes.Equal(have, []byte(text)) {
			return fmt.Errorf("%s is out of date: run make notices", out)
		}
		return nil
	}
	return os.WriteFile(out, []byte(text), 0o644) // #nosec G306 -- a file committed to the repo
}

// listModules lists the modules the program links on every platform, other
// than its own (main) module, sorted by path.
func listModules(pkg string) ([]module, error) {
	seen := map[string]module{}
	for _, goos := range platforms {
		cmd := exec.CommandContext(context.Background(), "go", "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Version}}\t{{.Dir}}{{end}}{{end}}", pkg) // #nosec G204 -- fixed command, developer's package path
		cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
		cmd.Stderr = os.Stderr
		b, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("go list for %s: %w", goos, err)
		}
		mods, err := parseModules(string(b))
		if err != nil {
			return nil, err
		}
		for _, m := range mods {
			seen[m.Path] = m
		}
	}
	out := make([]module, 0, len(seen))
	for _, m := range seen {
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b module) int { return strings.Compare(a.Path, b.Path) })
	return out, nil
}

// parseModules reads `go list` lines (path, version, dir, tab-separated).
func parseModules(s string) ([]module, error) {
	var mods []module
	for line := range strings.Lines(s) {
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 3 || f[0] == "" || f[2] == "" {
			return nil, fmt.Errorf("unexpected go list line %q", line)
		}
		mods = append(mods, module{Path: f[0], Version: f[1], Dir: f[2]})
	}
	return mods, nil
}

func goEnv() (goroot, version string, err error) {
	b, err := exec.CommandContext(context.Background(), "go", "env", "GOROOT", "GOVERSION").Output()
	if err != nil {
		return "", "", fmt.Errorf("go env: %w", err)
	}
	f := strings.Fields(string(b))
	if len(f) != 2 {
		return "", "", errors.New("go env: unexpected output")
	}
	return f[0], f[1], nil
}

// render writes the header, then one section per component: Go first (its
// standard library and runtime are in every program), then each module.
func render(header, goroot, goVersion string, mods []module) (string, error) {
	var b strings.Builder
	b.WriteString(strings.TrimRight(strings.ReplaceAll(header, "\r\n", "\n"), "\n"))
	b.WriteString("\n")
	goLicense, err := os.ReadFile(filepath.Join(goroot, "LICENSE")) // #nosec G304 -- the Go installation
	if err != nil {
		return "", err
	}
	section(&b, "Go ("+goVersion+": the standard library and runtime)", "https://go.dev", []licenseText{{"LICENSE", string(goLicense)}})
	for _, m := range mods {
		texts, err := licenseTexts(m.Dir)
		if err != nil {
			return "", err
		}
		if len(texts) == 0 {
			return "", fmt.Errorf("%s %s has no license file in %s", m.Path, m.Version, m.Dir)
		}
		section(&b, m.Path+" "+m.Version, "https://"+m.Path, texts)
	}
	return b.String(), nil
}

type licenseText struct{ name, text string }

// licenseTexts reads a module's license and notice files from its root.
func licenseTexts(dir string) ([]licenseText, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []licenseText
	for _, e := range entries {
		if !e.Type().IsRegular() || !licenseFile.MatchString(e.Name()) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name())) // #nosec G304 -- a file in the module cache
		if err != nil {
			return nil, err
		}
		out = append(out, licenseText{e.Name(), string(b)})
	}
	return out, nil
}

func section(b *strings.Builder, title, url string, texts []licenseText) {
	b.WriteString("\n\n")
	b.WriteString(strings.Repeat("=", 78))
	b.WriteString("\n")
	b.WriteString(title)
	b.WriteString("\n")
	b.WriteString(url)
	b.WriteString("\n")
	b.WriteString(strings.Repeat("=", 78))
	b.WriteString("\n")
	for i, t := range texts {
		if len(texts) > 1 {
			if i > 0 {
				b.WriteString("\n")
			}
			b.WriteString("--- " + t.name + " ---\n")
		}
		b.WriteString("\n")
		b.WriteString(strings.TrimRight(strings.ReplaceAll(t.text, "\r\n", "\n"), "\n"))
		b.WriteString("\n")
	}
}
