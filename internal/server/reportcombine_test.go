// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/burrowscope/burrowscope/inventory"
	"github.com/burrowscope/burrowscope/report"
)

// reportCombineExt combines the loaded scan with nothing (a copy, as a
// stand-in for several vCenters) and makes that scan's report itself,
// with a vCenter column as a lead; nil while give is false.
type reportCombineExt struct {
	fakeExt
	give  atomic.Bool
	calls atomic.Int32
}

func (e *reportCombineExt) Combine(inv *inventory.Inventory) *inventory.Inventory {
	c := *inv
	return &c
}

func (e *reportCombineExt) CombinedReport(inv *inventory.Inventory, _ time.Time) *report.Report {
	e.calls.Add(1)
	if !e.give.Load() {
		return nil
	}
	return report.New(report.Overview{Server: "made by the edition"}, report.View{
		ID: "vms", Group: "Compute", Label: "VMs", Collected: true, Columns: []string{"Name"},
		Rows: []report.Row{report.NewRow(nil, report.Text("a")), report.NewRow(nil, report.Text("b")), report.NewRow(nil, report.Text("c"))},
		Lead: &report.Lead{Column: "vCenter", Values: []report.Cell{report.Text("vc1"), report.Text("vc2")}, Starts: []int{0, 2}},
	})
}

// countBuilds counts report.Build calls by the server.
func countBuilds(t *testing.T) *atomic.Int32 {
	var n atomic.Int32
	old := buildReport
	buildReport = func(inv *inventory.Inventory, now time.Time) *report.Report {
		n.Add(1)
		return old(inv, now)
	}
	t.Cleanup(func() { buildReport = old })
	return &n
}

// When the edition makes the combined scan's report, the server uses it
// and builds none of its own; the vCenter column (a lead) reaches the page
// and the exports without copying the rows' cells.
func TestEditionMakesTheCombinedReport(t *testing.T) {
	builds := countBuilds(t)
	ext := &reportCombineExt{}
	ext.give.Store(true)
	s := newExtServer(t, ext)
	do(t, s, req{method: http.MethodPost, path: "/api/demo"})
	if builds.Load() != 0 || ext.calls.Load() != 1 {
		t.Errorf("server built %d reports, the edition %d", builds.Load(), ext.calls.Load())
	}
	if w := do(t, s, req{path: "/api/overview"}); !strings.Contains(w.Body.String(), `"server":"made by the edition"`) {
		t.Errorf("overview: %s", w.Body.String())
	}
	if w := do(t, s, req{path: "/api/views/vms"}); !strings.Contains(w.Body.String(), `"lead":{"column":"vCenter","values":[{"t":"vc1"},{"t":"vc2"}],"starts":[0,2]}`) {
		t.Errorf("view: %s", w.Body.String())
	}
	csv := do(t, s, req{path: "/api/export/csv/vms"}).Body.String()
	if want := "vCenter,Name\nvc1,a\nvc1,b\nvc2,c\n"; !strings.HasSuffix(csv, want) {
		t.Errorf("csv %q, want %q", csv, want)
	}
	if w := do(t, s, req{path: "/api/export/xlsx"}); w.Code != http.StatusOK {
		t.Errorf("xlsx: %d", w.Code)
	}

	// nil: the server builds the report as usual.
	ext.give.Store(false)
	do(t, s, req{method: http.MethodPost, path: "/api/demo"})
	if builds.Load() != 1 {
		t.Errorf("server built %d reports after the edition gave none", builds.Load())
	}
	if w := do(t, s, req{path: "/api/overview"}); strings.Contains(w.Body.String(), "made by the edition") {
		t.Error("the edition's old report is still shown")
	}
}
