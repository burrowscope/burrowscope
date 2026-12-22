// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package demosite builds a static demo site: the real web app plus a
// stand-in for the server (demo.js) that answers from responses recorded
// from the real server with demo data loaded. The site needs no backend,
// so it can be hosted anywhere to show what BurrowScope looks like.
//
// It works for any edition: an edition's browser modules are copied under
// ext/, and Options says which of its own endpoints to record. The free
// edition's `make demo-site` (tools/mkdemo) uses it; so can another
// edition's build.
package demosite

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/burrowscope/burrowscope/edition"
	"github.com/burrowscope/burrowscope/internal/logbuf"
	"github.com/burrowscope/burrowscope/internal/server"
	"github.com/burrowscope/burrowscope/internal/version"
	"github.com/burrowscope/burrowscope/notices"
	"github.com/burrowscope/burrowscope/web"
)

//go:embed demo.js demo.css
var assets embed.FS

// port only decides which Host header the in-process server accepts.
const port = 7600

// Options describe a demo site.
type Options struct {
	Out  string // output folder (replaced only if it is a demo site)
	Link string // where the banner's "Get BurrowScope" link points (https)
	// Edition is the edition to record; its zero value is the free one.
	Edition edition.Edition
	// Prepare runs after the demo data is loaded and before recording,
	// e.g. to open a comparison through the edition's own API.
	Prepare func(c *Client) error
	// Gets are more GET endpoints to record (an edition's own), and
	// Downloads more responses to save as files (e.g. a report).
	Gets, Downloads []string
	// Switch, when set, shows "Free | Pro" in the banner: links (relative
	// to this site, or https) to each edition's demo, and which this is.
	Switch *Switch
	// Scenes are actions that work in the demo even though they change
	// what the app shows (e.g. opening a kept scan). Each is recorded as a
	// snapshot of its own: from the prepared state, the request is made
	// and everything is recorded again. In the demo, making that request
	// switches to its snapshot.
	Scenes []Scene
	// Edit, when set, may change a recorded GET response before it is
	// saved, e.g. to mark what works in the demo. It sees every snapshot's,
	// and the live log ("/api/logs").
	Edit func(path string, body []byte) ([]byte, error)
}

// Scene is a request (a POST under /api/) that the demo answers by
// switching to a snapshot recorded after it.
type Scene struct {
	Method, Path string
}

// Switch links the free and Pro demos to each other.
type Switch struct {
	Free    string `json:"free"`
	Pro     string `json:"pro"`
	Current string `json:"current"` // "free" or "pro"
}

// Summary says what was built.
type Summary struct {
	Views int
	Bytes int
}

// Client calls the in-process server as the signed-in page would.
type Client struct {
	h     http.Handler
	token string
}

// Do makes a request and returns the response.
func (c *Client) Do(method, path string, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
	req.Host = "127.0.0.1:" + strconv.Itoa(port)
	req.Header.Set("Authorization", "Bearer "+c.token)
	if method != http.MethodGet {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "http://"+req.Host)
	}
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, req)
	return w
}

func (c *Client) get(path string) (*httptest.ResponseRecorder, error) {
	w := c.Do(http.MethodGet, path, "")
	if w.Code != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %d %s", path, w.Code, w.Body.String())
	}
	return w, nil
}

// Build writes the demo site.
func Build(o Options) (Summary, error) {
	var sum Summary
	if u, err := url.Parse(o.Link); err != nil || u.Scheme != "https" || u.Host == "" {
		return sum, fmt.Errorf("the link must be an https URL, got %q", o.Link)
	}
	if o.Switch != nil {
		for _, l := range []string{o.Switch.Free, o.Switch.Pro} {
			if !safeLink(l) {
				return sum, fmt.Errorf("switch link %q must be a relative path or an https URL", l)
			}
		}
		if o.Switch.Current != "free" && o.Switch.Current != "pro" {
			return sum, errors.New(`switch: Current must be "free" or "pro"`)
		}
	}
	if o.Edition.Name == "" {
		o.Edition = edition.Free()
	}

	logs := logbuf.New()
	srv := server.New(server.Config{
		Port: port, Static: web.Static(), Logs: logs, Edition: o.Edition,
		Log: slog.New(logs.Handler(slog.NewTextHandler(io.Discard, nil))),
	})
	c := &Client{h: srv.Handler(), token: srv.Token()}
	for _, sc := range o.Scenes {
		if sc.Method == http.MethodGet || !strings.HasPrefix(sc.Path, "/api/") || strings.Contains(sc.Path, "?") {
			return sum, fmt.Errorf("scene %s %s: must be a request under /api/ that isn't a GET, without a query", sc.Method, sc.Path)
		}
	}
	// prepared loads the demo data and runs Prepare: the state the demo
	// opens on, and each scene starts from.
	prepared := func() error {
		srv.LoadDemo()
		if o.Prepare != nil {
			if err := o.Prepare(c); err != nil {
				return fmt.Errorf("prepare: %w", err)
			}
		}
		return nil
	}
	if err := prepared(); err != nil {
		return sum, err
	}

	if err := clearOut(o.Out); err != nil {
		return sum, err
	}
	if err := write(filepath.Join(o.Out, marker), []byte("Generated by demosite (make demo-site). Safe to delete.\n")); err != nil {
		return sum, err
	}
	if err := copyApp(o.Out, o.Edition); err != nil {
		return sum, err
	}

	data := siteData{
		Version: version.Version, Captured: time.Now().UTC().Format("2006-01-02"), Link: o.Link, Switch: o.Switch,
		Scenes: map[string]sceneRef{},
	}
	views, err := c.snapshot(&data.snapshot, o, "")
	if err != nil {
		return sum, err
	}
	// The log as it was in the prepared state, before the scenes below.
	lw, err := c.get("/api/logs?after=0")
	if err != nil {
		return sum, err
	}
	logLines := bytes.TrimSpace(lw.Body.Bytes())
	if o.Edit != nil {
		if logLines, err = o.Edit("/api/logs", logLines); err != nil {
			return sum, fmt.Errorf("edit /api/logs: %w", err)
		}
	}
	data.Logs = json.RawMessage(logLines)
	for i, sc := range o.Scenes {
		// Back to the prepared state: closing the scan also resets the
		// edition's state for it.
		if w := c.Do(http.MethodPost, "/api/disconnect", ""); w.Code != http.StatusOK {
			return sum, fmt.Errorf("scene %s %s: closing the scan: %d %s", sc.Method, sc.Path, w.Code, w.Body.String())
		}
		if err := prepared(); err != nil {
			return sum, err
		}
		w := c.Do(sc.Method, sc.Path, "")
		if w.Code < 200 || w.Code > 299 {
			return sum, fmt.Errorf("scene %s %s: %d %s", sc.Method, sc.Path, w.Code, w.Body.String())
		}
		var snap snapshot
		if _, err := c.snapshot(&snap, o, "scene-"+strconv.Itoa(i+1)+"/"); err != nil {
			return sum, fmt.Errorf("scene %s %s: %w", sc.Method, sc.Path, err)
		}
		b, err := json.Marshal(snap)
		if err != nil {
			return sum, err
		}
		file := "demo-scene-" + strconv.Itoa(i+1) + ".json"
		if err := write(filepath.Join(o.Out, file), b); err != nil {
			return sum, err
		}
		data.Scenes[strings.ToUpper(sc.Method)+" "+sc.Path] = sceneRef{
			File: file, Status: w.Code, Response: json.RawMessage(bytes.TrimSpace(w.Body.Bytes())),
		}
		sum.Bytes += len(b)
	}
	b, err := json.Marshal(data)
	if err != nil {
		return sum, err
	}
	if err := write(filepath.Join(o.Out, "demo-data.json"), b); err != nil {
		return sum, err
	}
	sum.Views = views
	sum.Bytes += len(b)
	return sum, nil
}

// snapshot records everything the app reads in the current state: the
// state, overview and views with every row, an edition's own endpoints,
// and the exports as files under downloads/<dir>. It returns how many
// views there are.
func (c *Client) snapshot(snap *snapshot, o Options, dir string) (int, error) {
	snap.API = map[string]json.RawMessage{}
	snap.Downloads = map[string]download{}
	record := func(p string) error {
		w, err := c.get(p)
		if err != nil {
			return err
		}
		body := bytes.TrimSpace(w.Body.Bytes())
		if o.Edit != nil {
			if body, err = o.Edit(p, body); err != nil {
				return fmt.Errorf("edit %s: %w", p, err)
			}
		}
		snap.API[p] = json.RawMessage(body)
		return nil
	}
	for _, p := range append([]string{"/api/state", "/api/overview", "/api/views"}, o.Gets...) {
		if err := record(p); err != nil {
			return 0, err
		}
	}
	var views []struct {
		ID    string `json:"id"`
		Count int    `json:"count"`
	}
	if err := json.Unmarshal(snap.API["/api/views"], &views); err != nil {
		return 0, err
	}
	for _, v := range views {
		p := "/api/views/" + v.ID
		if err := record(p); err != nil {
			return 0, err
		}
		var view struct {
			Rev uint64 `json:"rev"`
		}
		if err := json.Unmarshal(snap.API[p], &view); err != nil {
			return 0, err
		}
		rev := "?rev=" + strconv.FormatUint(view.Rev, 10)
		for i := range v.Count {
			w, err := c.get(p + "/rows/" + strconv.Itoa(i) + rev)
			if err != nil {
				return 0, err
			}
			snap.API[p+"/rows/"+strconv.Itoa(i)] = json.RawMessage(bytes.TrimSpace(w.Body.Bytes()))
		}
		d, err := c.save(o.Out, dir, "/api/export/csv/"+v.ID)
		if err != nil {
			return 0, err
		}
		snap.Downloads["/api/export/csv/"+v.ID] = d
	}
	for _, p := range append([]string{"/api/export/xlsx", "/api/export/json"}, o.Downloads...) {
		d, err := c.save(o.Out, dir, p)
		if err != nil {
			return 0, err
		}
		snap.Downloads[strings.SplitN(p, "?", 2)[0]] = d
	}
	return len(views), nil
}

func safeLink(l string) bool {
	u, err := url.Parse(l)
	// Browsers read a backslash as a slash, so "/\evil.example" would
	// be another site: none in a link.
	if err != nil || l == "" || strings.Contains(l, `\`) {
		return false
	}
	if u.Scheme == "" && u.Host == "" {
		return !strings.HasPrefix(l, "//")
	}
	return u.Scheme == "https" && u.Host != ""
}

// siteData is demo-data.json, read by demo.js: the snapshot the demo
// opens on, and where each scene's is.
type siteData struct {
	Version  string  `json:"version"`
	Captured string  `json:"captured"`
	Link     string  `json:"link"`
	Switch   *Switch `json:"switch,omitempty"`
	snapshot
	Logs   json.RawMessage     `json:"logs"`
	Scenes map[string]sceneRef `json:"scenes"`
}

// snapshot is what the app reads in one state: API responses by path, and
// exports by path.
type snapshot struct {
	API       map[string]json.RawMessage `json:"api"`
	Downloads map[string]download        `json:"downloads"`
}

// sceneRef is a scene in demo-data.json, keyed by "METHOD /path": the
// response to the request itself, and the file with what follows.
type sceneRef struct {
	File     string          `json:"file"`
	Status   int             `json:"status"`
	Response json.RawMessage `json:"response"`
}

// download is an export recorded as a file next to the site.
type download struct {
	File string `json:"file"`
	Name string `json:"name"`
	Type string `json:"type"`
}

// save records a download under downloads/<dir>, named as the server
// names it.
func (c *Client) save(out, dir, path string) (download, error) {
	w, err := c.get(path)
	if err != nil {
		return download{}, err
	}
	_, params, err := mime.ParseMediaType(w.Header().Get("Content-Disposition"))
	name := params["filename"]
	if err != nil || name == "" || name != filepath.Base(name) || name == "." || name == ".." {
		return download{}, fmt.Errorf("GET %s: bad file name %q", path, name)
	}
	if err := write(filepath.Join(out, "downloads", filepath.FromSlash(dir), name), w.Body.Bytes()); err != nil {
		return download{}, err
	}
	return download{File: "downloads/" + dir + name, Name: name, Type: w.Header().Get("Content-Type")}, nil
}

// marker is the first file written into every site; an existing output
// folder is only replaced if it has one (even from a run that failed part
// way), so a mistyped -out can't delete anything else.
const marker = ".burrowscope-demo-site"

func clearOut(out string) error {
	entries, err := os.ReadDir(out)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		if _, err := os.Stat(filepath.Join(out, marker)); err != nil {
			return fmt.Errorf("refusing to replace %s: it is not a demo site (no %s)", out, marker)
		}
	}
	return os.RemoveAll(out)
}

// copyApp copies the web app (and an edition's modules, under ext/) and
// adds the demo's script and stylesheet. demo.js is a classic script, so
// it runs before the app's module and is in place for its first request.
func copyApp(out string, ed edition.Edition) error {
	err := fs.WalkDir(web.Static(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(web.Static(), p)
		if err != nil {
			return err
		}
		if p == "index.html" {
			const app = `<script type="module" src="app.js"></script>`
			if !bytes.Contains(b, []byte(app)) {
				return fmt.Errorf("index.html: %s not found", app)
			}
			b = bytes.Replace(b, []byte(app), []byte(`<meta name="robots" content="noindex">
  <link rel="stylesheet" href="demo.css">
  <script src="demo.js"></script>
  `+app), 1)
		}
		return write(filepath.Join(out, filepath.FromSlash(p)), b)
	})
	if err != nil {
		return err
	}
	if ed.Ext != nil {
		ext := ed.Ext.Assets()
		if err := fs.WalkDir(ext, ".", func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := fs.ReadFile(ext, p)
			if err != nil {
				return err
			}
			return write(filepath.Join(out, "ext", filepath.FromSlash(p)), b)
		}); err != nil {
			return err
		}
	}
	for _, name := range []string{"demo.js", "demo.css"} {
		b, err := assets.ReadFile(name)
		if err != nil {
			return err
		}
		if err := write(filepath.Join(out, name), b); err != nil {
			return err
		}
	}
	// The footer's Licenses button opens this, as in the app.
	return write(filepath.Join(out, "third-party-notices.txt"), []byte(notices.Text))
}

// write saves a site file. The site is public sample data that a web
// server must be able to read, hence world-readable permissions.
func write(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- public static site
		return err
	}
	return os.WriteFile(path, b, 0o644) // #nosec G306 -- public static site
}
