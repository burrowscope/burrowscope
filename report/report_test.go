// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

package report_test

import (
	"testing"
	"time"

	"github.com/burrowscope/burrowscope/demo"
	"github.com/burrowscope/burrowscope/inventory"
	"github.com/burrowscope/burrowscope/report"
)

var now = time.Date(2026, 10, 30, 14, 0, 0, 0, time.UTC)

func TestDemoFillsEveryView(t *testing.T) {
	r := report.Build(demo.Inventory(now), now)

	if got := len(r.Views); got != 30 {
		t.Fatalf("got %d views, want 30", got)
	}
	for _, v := range r.Views {
		if len(v.Rows) == 0 {
			t.Errorf("view %q has no rows", v.ID)
		}
		for i, row := range v.Rows {
			if len(row.Cells) != len(v.Columns) {
				t.Errorf("view %q row %d: %d cells for %d columns", v.ID, i, len(row.Cells), len(v.Columns))
			}
			if len(row.Detail()) == 0 {
				t.Errorf("view %q row %d has no detail", v.ID, i)
			}
		}
	}
}

func TestDetailAddsInformationBeyondTheTable(t *testing.T) {
	r := report.Build(demo.Inventory(now), now)
	v, ok := r.View("vms")
	if !ok {
		t.Fatal("vms view missing")
	}
	fields := 0
	for _, s := range v.Rows[0].Detail() {
		fields += len(s.Fields) + len(s.Rows)
	}
	if fields <= len(v.Columns) {
		t.Errorf("detail has %d entries, want more than the %d table columns", fields, len(v.Columns))
	}
}

func TestDemoFindings(t *testing.T) {
	r := report.Build(demo.Inventory(now), now)
	want := map[string]bool{"snapshots": false, "multipath": false, "builds": false, "datastores": false, "tools": false, "orphans": false, "media": false}
	for _, a := range r.Overview.Attention {
		if _, ok := want[a.View]; ok {
			want[a.View] = true
		}
	}
	for view, found := range want {
		if !found {
			t.Errorf("no overview finding points at %q", view)
		}
	}
	if r.Overview.Attention[0].Severity != report.ToneCrit {
		t.Errorf("first finding severity = %q, want crit", r.Overview.Attention[0].Severity)
	}
}

func TestNotCollectedIsReported(t *testing.T) {
	inv := &inventory.Inventory{
		NotCollected:        []string{"files"},
		NotCollectedReasons: map[string]string{"files": "lacks Datastore → Browse datastore"},
	}
	r := report.Build(inv, now)
	files, _ := r.View("files")
	vms, _ := r.View("vms")
	if files.Collected || !vms.Collected {
		t.Errorf("collected flags: files=%v vms=%v, want false/true", files.Collected, vms.Collected)
	}
	if files.Note != "lacks Datastore → Browse datastore" || vms.Note != "" {
		t.Errorf("notes: files=%q vms=%q", files.Note, vms.Note)
	}
	if vms.Rows == nil {
		t.Error("empty view rows should be [] not nil so JSON is an array")
	}
}

func TestSnapshotAgeTones(t *testing.T) {
	inv := &inventory.Inventory{VMs: []inventory.VM{{
		Name: "vm1", PowerState: "poweredOn",
		Snapshots: []inventory.Snapshot{
			{Name: "fresh", Created: now.AddDate(0, 0, -2)},
			{Name: "aging", Created: now.AddDate(0, 0, -10)},
			{Name: "old", Created: now.AddDate(0, 0, -45)},
		},
	}}}
	v, _ := report.Build(inv, now).View("snapshots")
	want := []report.Tone{report.ToneOK, report.ToneWarn, report.ToneCrit}
	for i, row := range v.Rows {
		if got := row.Cells[3].Tone; got != want[i] {
			t.Errorf("snapshot %d age tone = %q, want %q", i, got, want[i])
		}
	}
}
