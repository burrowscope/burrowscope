// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package report_test

import (
	"slices"
	"strconv"
	"strings"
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

// Datastores whose files could not be listed make the views built from the
// file listing say they are incomplete, and the overview too; the other
// views don't.
func TestPartialFilesAreReported(t *testing.T) {
	inv := &inventory.Inventory{
		Files: []inventory.DatastoreFile{{Datastore: "ds-ok", Path: "old/old.vmdk", Type: "Virtual disk", Orphan: "Not attached to any VM"}},
		FilesUnlisted: []inventory.UnlistedDatastore{
			{Datastore: "ds-a", Reason: "Permission denied."}, {Datastore: "ds-b", Reason: "Permission denied."},
			{Datastore: "ds-c", Reason: "Took too long."}, {Datastore: "ds-d", Reason: "Permission denied."},
			{Datastore: "ds-e", Reason: "Permission denied."}, {Datastore: "ds-f", Reason: "Permission denied."},
		},
	}
	r := report.Build(inv, now)
	for _, id := range []string{"files", "orphans", "health"} {
		v, _ := r.View(id)
		if !v.Collected || !strings.Contains(v.Partial, "6 datastores") ||
			!strings.Contains(v.Partial, "Permission denied (ds-a, ds-b, ds-d and 2 more)") || !strings.Contains(v.Partial, "Took too long (ds-c)") {
			t.Errorf("%s: partial %q", id, v.Partial)
		}
	}
	if vms, _ := r.View("vms"); vms.Partial != "" {
		t.Errorf("vms: partial %q", vms.Partial)
	}
	if !slices.ContainsFunc(r.Overview.Attention, func(a report.Attention) bool {
		return a.View == "files" && strings.Contains(a.Title, "6 datastores not listed") && a.Sub == "ds-a, ds-b, ds-c and 3 more"
	}) {
		t.Errorf("overview attention: %+v", r.Overview.Attention)
	}

	// Every datastore listed: nothing says partial.
	inv.FilesUnlisted = nil
	r = report.Build(inv, now)
	if files, _ := r.View("files"); files.Partial != "" || slices.ContainsFunc(r.Overview.Attention, func(a report.Attention) bool { return a.View == "files" }) {
		t.Errorf("complete listing: partial %q, attention %+v", files.Partial, r.Overview.Attention)
	}
}

// A crafted scan listing very many unlisted datastores, each with its own
// long reason, still gives a short note, quickly.
func TestPartialNoteIsBounded(t *testing.T) {
	inv := &inventory.Inventory{}
	long := strings.Repeat("x", 500)
	for i := range 100_000 {
		inv.FilesUnlisted = append(inv.FilesUnlisted, inventory.UnlistedDatastore{Datastore: long, Reason: strconv.Itoa(i) + long})
	}
	start := time.Now()
	r := report.Build(inv, now)
	files, _ := r.View("files")
	if len(files.Partial) > 5_000 || !strings.Contains(files.Partial, "99995 other reasons") {
		t.Errorf("partial note of %d bytes: %.300s", len(files.Partial), files.Partial)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("report took %v", took)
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
