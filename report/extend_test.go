// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package report_test

import (
	"reflect"
	"runtime"
	"testing"
	"time"

	"github.com/burrowscope/burrowscope/demo"
	"github.com/burrowscope/burrowscope/report"
)

// BuildOverview is Build's Overview, at a fraction of the cost: no view
// is built.
func TestBuildOverviewIsBuildsOverview(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	inv := demo.Inventory(now)
	if got, want := report.BuildOverview(inv, now), report.Build(inv, now).Overview; !reflect.DeepEqual(got, want) {
		t.Fatalf("overview differs:\n got %+v\nwant %+v", got, want)
	}
	alloc := func(f func()) uint64 {
		var a, b runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&a)
		f()
		runtime.ReadMemStats(&b)
		return b.TotalAlloc - a.TotalAlloc
	}
	full := alloc(func() { report.Build(inv, now) })
	only := alloc(func() { report.BuildOverview(inv, now) })
	if only*2 > full {
		t.Errorf("BuildOverview allocated %d KiB, Build %d KiB", only>>10, full>>10)
	}
}

// A lead column comes first in Header and in every row's cells, by runs.
func TestLeadColumn(t *testing.T) {
	rows := []report.Row{report.NewRow(nil, report.Text("a")), report.NewRow(nil, report.Text("b")), report.NewRow(nil, report.Text("c")), report.NewRow(nil, report.Text("d"))}
	v := report.View{Columns: []string{"Name"}, Rows: rows}
	if !reflect.DeepEqual(v.Header(), []string{"Name"}) || &v.RowCells(1, nil)[0] != &rows[1].Cells[0] {
		t.Error("without a lead: the view's own columns and cells")
	}
	v.Lead = &report.Lead{Column: "vCenter", Values: []report.Cell{report.Text("vc1"), report.Text("vc2")}, Starts: []int{1, 3}}
	if !reflect.DeepEqual(v.Header(), []string{"vCenter", "Name"}) {
		t.Errorf("header %v", v.Header())
	}
	var got []string
	var buf []report.Cell
	for i := range v.Rows {
		buf = v.RowCells(i, buf)
		got = append(got, buf[0].Text+"|"+buf[1].Text)
	}
	if want := []string{"|a", "vc1|b", "vc1|c", "vc2|d"}; !reflect.DeepEqual(got, want) {
		t.Errorf("rows %v, want %v", got, want)
	}
	if len(rows[0].Cells) != 1 {
		t.Error("the rows' cells were changed")
	}
	r := report.New(report.Overview{Server: "x"}, v, report.View{ID: "", Label: "again"})
	if len(r.Views) != 1 || r.Views[0].Label != "again" || r.Overview.Server != "x" {
		t.Errorf("New: %+v", r.Views)
	}
}
