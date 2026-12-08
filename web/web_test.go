// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package web

import (
	"io/fs"
	"strings"
	"testing"
)

func TestStatic(t *testing.T) {
	static := Static()
	// Rooted at static/: the app's files sit at the top, not under static/.
	for _, name := range []string{"index.html", "app.js", "api.js", "dom.js", "app.css", "favicon.svg"} {
		if fi, err := fs.Stat(static, name); err != nil || fi.Size() == 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := fs.Stat(static, "static"); err == nil {
		t.Error("Static is not rooted at the static directory")
	}
	idx, err := fs.ReadFile(static, "index.html")
	if err != nil || !strings.Contains(string(idx), "app.js") {
		t.Errorf("index.html does not load app.js: %v", err)
	}
}
