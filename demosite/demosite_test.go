// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package demosite

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/burrowscope/burrowscope/edition"
	"github.com/burrowscope/burrowscope/inventory"
	"github.com/burrowscope/burrowscope/report"
)

func TestBuildFree(t *testing.T) {
	out := filepath.Join(t.TempDir(), "demo")
	sum, err := Build(Options{Out: out, Link: "https://burrowscope.com/", Switch: &Switch{Free: "./", Pro: "pro/", Current: "free"}})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Views < 20 {
		t.Errorf("views: %d", sum.Views)
	}
	idx, _ := os.ReadFile(filepath.Join(out, "index.html"))
	if !strings.Contains(string(idx), `<meta name="robots" content="noindex">`) || !strings.Contains(string(idx), `demo.js`) {
		t.Error("index.html lacks noindex or the demo script")
	}
	var d struct {
		Switch *Switch                    `json:"switch"`
		API    map[string]json.RawMessage `json:"api"`
	}
	b, _ := os.ReadFile(filepath.Join(out, "demo-data.json"))
	if err := json.Unmarshal(b, &d); err != nil || d.Switch == nil || d.Switch.Pro != "pro/" || d.API["/api/state"] == nil {
		t.Errorf("demo-data.json: %v %+v", err, d.Switch)
	}
	// A second build replaces the first; another folder is never removed.
	if _, err := Build(Options{Out: out, Link: "https://burrowscope.com/"}); err != nil {
		t.Errorf("rebuild: %v", err)
	}
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "keep.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Build(Options{Out: other, Link: "https://burrowscope.com/"}); err == nil {
		t.Error("replaced a folder that is not a demo site")
	}
}

func TestBuildChecksLinks(t *testing.T) {
	for _, o := range []Options{
		{Link: "http://burrowscope.com/"},
		{Link: "https://burrowscope.com/", Switch: &Switch{Free: "javascript:alert(1)", Pro: "pro/", Current: "free"}},
		{Link: "https://burrowscope.com/", Switch: &Switch{Free: "./", Pro: "//evil.example/", Current: "free"}},
		{Link: "https://burrowscope.com/", Switch: &Switch{Free: "./", Pro: `/\evil.example/`, Current: "free"}},
		{Link: "https://burrowscope.com/", Switch: &Switch{Free: "./", Pro: "pro/", Current: "team"}},
	} {
		o.Out = filepath.Join(t.TempDir(), "demo")
		if _, err := Build(o); err == nil {
			t.Errorf("%+v accepted", o)
		}
	}
}

// ext is a stand-in edition with a browser module and endpoints.
type ext struct{}

func (ext) Augment(*report.Report, *inventory.Inventory) {}
func (ext) State() any                                   { return nil }
func (ext) Reset()                                       {}

func (ext) Routes(mux *http.ServeMux, _ edition.Host) {
	mux.HandleFunc("GET /api/ext/hello", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"hello":1}`)) })
	mux.HandleFunc("POST /api/ext/poke", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
}
func (ext) Assets() fs.FS     { return fstest.MapFS{"x.js": {Data: []byte("export {}")}} }
func (ext) Scripts() []string { return []string{"x.js"} }

func TestBuildAnEdition(t *testing.T) {
	out := filepath.Join(t.TempDir(), "demo")
	poked := false
	_, err := Build(Options{
		Out: out, Link: "https://burrowscope.com/", Edition: edition.Edition{Name: "Test", Ext: ext{}},
		Gets: []string{"/api/ext/hello"},
		Prepare: func(c *Client) error {
			poked = c.Do(http.MethodPost, "/api/ext/poke", "").Code == http.StatusNoContent
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !poked {
		t.Error("Prepare's POST didn't reach the edition")
	}
	if b, err := os.ReadFile(filepath.Join(out, "ext", "x.js")); err != nil || string(b) != "export {}" {
		t.Errorf("edition module: %q %v", b, err)
	}
	b, _ := os.ReadFile(filepath.Join(out, "demo-data.json"))
	if !strings.Contains(string(b), `"/api/ext/hello":{"hello":1}`) {
		t.Error("the edition's endpoint wasn't recorded")
	}
}

// counter is a stand-in edition with state: bump changes what hello says,
// and closing the scan (Reset) puts it back.
type counter struct{ n *int }

func (counter) Augment(*report.Report, *inventory.Inventory) {}
func (counter) State() any                                   { return nil }
func (c counter) Reset()                                     { *c.n = 0 }
func (counter) Assets() fs.FS                                { return fstest.MapFS{} }
func (counter) Scripts() []string                            { return nil }

func (c counter) Routes(mux *http.ServeMux, _ edition.Host) {
	mux.HandleFunc("GET /api/ext/hello", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"n":%d}`, *c.n)
	})
	mux.HandleFunc("POST /api/ext/bump", func(w http.ResponseWriter, _ *http.Request) {
		*c.n++
		_, _ = w.Write([]byte(`{"bumped":true}`))
	})
}

func TestBuildScenes(t *testing.T) {
	out := filepath.Join(t.TempDir(), "demo")
	n := 0
	_, err := Build(Options{
		Out: out, Link: "https://burrowscope.com/", Edition: edition.Edition{Name: "Test", Ext: counter{&n}},
		Gets:   []string{"/api/ext/hello"},
		Scenes: []Scene{{Method: http.MethodPost, Path: "/api/ext/bump"}},
		Edit: func(path string, body []byte) ([]byte, error) {
			if path == "/api/ext/hello" {
				return append(body[:len(body)-1], []byte(`,"edited":true}`)...), nil
			}
			return body, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	type snap struct {
		API       map[string]json.RawMessage `json:"api"`
		Downloads map[string]download        `json:"downloads"`
		Scenes    map[string]sceneRef        `json:"scenes"`
	}
	read := func(name string) snap {
		var s snap
		b, err := os.ReadFile(filepath.Join(out, name))
		if err != nil || json.Unmarshal(b, &s) != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return s
	}
	base := read("demo-data.json")
	if got := string(base.API["/api/ext/hello"]); got != `{"n":0,"edited":true}` {
		t.Errorf("prepared hello: %s", got)
	}
	sc, ok := base.Scenes["POST /api/ext/bump"]
	if !ok || sc.File != "demo-scene-1.json" || sc.Status != http.StatusOK || string(sc.Response) != `{"bumped":true}` {
		t.Fatalf("scene ref: %+v", base.Scenes)
	}
	scene := read(sc.File)
	if got := string(scene.API["/api/ext/hello"]); got != `{"n":1,"edited":true}` {
		t.Errorf("scene hello: %s", got)
	}
	if scene.API["/api/state"] == nil || len(scene.API) < 20 {
		t.Errorf("the scene isn't a full snapshot: %d responses", len(scene.API))
	}
	x := scene.Downloads["/api/export/xlsx"]
	if !strings.HasPrefix(x.File, "downloads/scene-1/") {
		t.Errorf("scene download: %+v", x)
	}
	if _, err := os.Stat(filepath.Join(out, filepath.FromSlash(x.File))); err != nil {
		t.Error(err)
	}
	if base.Downloads["/api/export/xlsx"].File == x.File {
		t.Error("the scene's exports overwrote the prepared ones")
	}

	for _, bad := range []Scene{{Method: http.MethodGet, Path: "/api/ext/hello"}, {Method: http.MethodPost, Path: "/elsewhere"}, {Method: http.MethodPost, Path: "/api/ext/bump?x=1"}} {
		if _, err := Build(Options{Out: filepath.Join(t.TempDir(), "demo"), Link: "https://burrowscope.com/", Scenes: []Scene{bad}}); err == nil {
			t.Errorf("scene %+v accepted", bad)
		}
	}
}
