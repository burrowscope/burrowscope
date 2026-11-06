// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

package app

import (
	"context"
	"flag"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/burrowscope/burrowscope/edition"
)

// -container listens on every interface, so it must not work on a normal
// machine, where that would put BurrowScope on the network.
func TestContainerModeRefusedOutsideContainer(t *testing.T) {
	for _, m := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(m); err == nil {
			t.Skip("running inside a container")
		}
	}
	t.Setenv(containerEnv, "1") // the opt-in alone is not enough without a runtime marker
	_, err := listenContainer(context.Background(), "127.0.0.1:7600")
	if err == nil || !strings.Contains(err.Error(), "only for the BurrowScope container image") {
		t.Fatalf("listenContainer outside a container: %v", err)
	}
}

func TestLoopbackOnlyWithoutContainerMode(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:7600", "[::]:7600", "192.0.2.1:7600", ":7600"} {
		if _, err := listen(context.Background(), addr, nil); err == nil || !strings.Contains(err.Error(), "never exposed to the network") {
			t.Errorf("listen(%q) = %v, want refusal", addr, err)
		}
	}
}

// A container runtime marker without the image's opt-in (toolbox,
// distrobox, a dev container) must not enable container mode.
func TestContainerModeNeedsOptIn(t *testing.T) {
	t.Setenv(containerEnv, "")
	if inContainer() {
		t.Error("inContainer without " + containerEnv + "=1")
	}
}

// flaggerExt is an edition extension that adds a flag.
type flaggerExt struct {
	edition.Extension
	dir string
}

func (f *flaggerExt) Flags(fs *flag.FlagSet) { fs.StringVar(&f.dir, "history-dir", "", "test flag") }

func TestEditionFlags(t *testing.T) {
	ext := &flaggerExt{}
	if _, err := parseFlags(edition.Edition{Name: "Test", Ext: ext}, []string{"-history-dir", "/x", "-demo"}, io.Discard); err != nil || ext.dir != "/x" {
		t.Errorf("edition flag: dir %q, err %v", ext.dir, err)
	}
	if _, err := parseFlags(edition.Free(), []string{"-history-dir", "/x"}, io.Discard); err == nil {
		t.Error("the free edition accepted another edition's flag")
	}
}
