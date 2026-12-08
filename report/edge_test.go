// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package report_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/burrowscope/burrowscope/inventory"
	"github.com/burrowscope/burrowscope/report"
)

const gib = 1 << 30

// troubled is a small inventory where every warning a cluster, host,
// datastore or license can raise is raised, which the demo does not do.
func troubled() *inventory.Inventory {
	return &inventory.Inventory{
		Clusters: []inventory.Cluster{
			{Name: "c1", DRSEnabled: true, DRSBehavior: "partiallyAutomated"},
			{Name: "c2", DRSEnabled: true}, // behavior unknown
		},
		Hosts: []inventory.Host{{
			Name: "h1", Cluster: "c1", Version: "7.0.1", ConnectionState: "disconnected",
			CPUCores: 2, MemoryBytes: 1 * gib,
			NICs: []inventory.HostNIC{
				{Device: "vmnic0", SpeedMbps: 100, Duplex: false},
				{Device: "vmnic1", SpeedMbps: 0},
			},
			HBAs:       []inventory.HBA{{Device: "vmhba0", Status: "offline"}},
			Multipaths: []inventory.Multipath{{Datastore: "ds1", Paths: 2}},
		}},
		VMs: []inventory.VM{{
			Name: "big", Host: "h1", Cluster: "c1", PowerState: "poweredOn", HWVersion: "vmx-13",
			VCPU: 20, MemoryMB: 4096, Datastore: "ds1",
			Disks: []inventory.Disk{
				{Label: "Hard disk 1", Datastore: "ds1", Mode: "independent_persistent"},
				{Label: "Hard disk 2", Datastore: "ds2", RDM: "physical"},
			},
		}},
		Datastores: []inventory.Datastore{
			{Name: "ds1", CapacityBytes: 100 * gib, FreeBytes: 50 * gib, UncommittedBytes: 200 * gib, Hosts: []string{"h1"}},
			{Name: "ds2", CapacityBytes: 100 * gib, FreeBytes: 90 * gib},
		},
		Licenses: []inventory.License{
			{Name: "vSphere", Used: 10, Total: 4, CostUnit: "cpuPackage", Expires: now.AddDate(0, 0, -1)},
		},
	}
}

func cellIn(t *testing.T, r *report.Report, view string, row, col int) report.Cell {
	t.Helper()
	v, ok := r.View(view)
	if !ok || row >= len(v.Rows) {
		t.Fatalf("view %q has no row %d", view, row)
	}
	return v.Rows[row].Cells[col]
}

func TestTroubledInventoryWarns(t *testing.T) {
	r := report.Build(troubled(), now)

	checks := []struct {
		name      string
		view      string
		row, col  int
		wantText  string
		wantTone  report.Tone
		checkText bool
	}{
		{"disconnected host", "hosts", 0, 8, "disconnected", report.ToneCrit, true},
		{"partially automated DRS", "clusters", 0, 4, "Partially automated", report.ToneWarn, true},
		{"DRS behavior unknown", "clusters", 1, 4, "Enabled", report.ToneWarn, true},
		{"vCPU ratio over 4:1", "clusters", 0, 6, "", report.ToneWarn, false},
		{"independent disk", "disks", 0, 6, "independent_persistent", report.ToneWarn, true},
		{"RDM disk", "disks", 1, 6, "RDM (physical)", report.ToneNone, true},
		{"offline HBA", "hba", 0, 6, "offline", report.ToneWarn, true},
		{"100 Mb NIC", "hostnics", 0, 3, "100 Mb/s", report.ToneWarn, true},
		{"half duplex", "hostnics", 0, 4, "Half", report.ToneNone, true},
		{"link down", "hostnics", 1, 3, "Link down", report.ToneCrit, true},
		{"no duplex when down", "hostnics", 1, 4, report.Dash, report.ToneNone, true},
		{"overcommit status", "overcommit", 0, 4, "Review", report.ToneWarn, true},
		{"vCPU overcommit", "overcommit", 0, 1, "", report.ToneWarn, false},
		{"vRAM overcommit", "overcommit", 0, 2, "", report.ToneWarn, false},
		{"storage overcommit", "overcommit", 0, 3, "", report.ToneWarn, false},
		{"license over-used", "licenses", 0, 2, "", report.ToneCrit, false},
		{"license expired", "licenses", 0, 4, "", report.ToneCrit, false},
	}
	for _, c := range checks {
		got := cellIn(t, r, c.view, c.row, c.col)
		if got.Tone != c.wantTone || (c.checkText && got.Text != c.wantText) {
			t.Errorf("%s: got %q/%q, want %q/%q", c.name, got.Text, got.Tone, c.wantText, c.wantTone)
		}
	}

	// The RDM disk sits on a datastore the VM's .vmx is not on; the VM
	// must still be listed under that datastore.
	ds, _ := r.View("datastores")
	if len(ds.Rows) != 2 {
		t.Fatalf("datastores: got %d rows, want 2", len(ds.Rows))
	}

	health, _ := r.View("health")
	var rules []string
	for _, row := range health.Rows {
		for _, s := range row.Detail() {
			for _, f := range s.Fields {
				if f.Label == "Rule" {
					rules = append(rules, f.Value)
				}
			}
		}
	}
	for _, want := range []string{"host-state", "cpu-overcommit", "mem-overcommit", "license-over", "license-lapsed", "ds-overprov", "hw-behind"} {
		if !slices.Contains(rules, want) {
			t.Errorf("health: rule %q not raised (got %v)", want, rules)
		}
	}
}

func TestReportLookups(t *testing.T) {
	r := report.Build(troubled(), now)

	if _, ok := r.View("nope"); ok {
		t.Error("View found an unknown ID")
	}
	for _, c := range []struct {
		id string
		i  int
	}{{"nope", 0}, {"vms", -1}, {"vms", 1}} {
		if _, ok := r.RowDetail(c.id, c.i); ok {
			t.Errorf("RowDetail(%q, %d) found a row", c.id, c.i)
		}
	}
	secs, ok := r.RowDetail("vms", 0)
	if !ok || len(secs) == 0 {
		t.Fatalf("RowDetail(vms, 0) = %v, %v; want sections", secs, ok)
	}

	sums := r.Summaries()
	if len(sums) != len(r.Views) {
		t.Fatalf("got %d summaries for %d views", len(sums), len(r.Views))
	}
	for i, s := range sums {
		v := r.Views[i]
		if s.ID != v.ID || s.Count != len(v.Rows) || s.Group != v.Group || s.Collected != v.Collected {
			t.Errorf("summary %d = %+v, does not match view %q", i, s, v.ID)
		}
	}

	if got := (report.Row{}).Detail(); got == nil || len(got) != 0 {
		t.Errorf("a row without detail gave %v, want an empty non-nil slice", got)
	}
}

// Editions add views through AddView and the exported helpers; this is
// the contract they rely on.
func TestAddViewContract(t *testing.T) {
	r := report.Build(troubled(), now)
	n := len(r.Views)

	r.AddView(report.View{ID: "extra", Group: "Pro", Label: "Extra", Columns: []string{"A"}})
	v, ok := r.View("extra")
	if !ok || len(r.Views) != n+1 || r.Views[n].ID != "extra" {
		t.Fatalf("AddView did not append: ok=%v views=%d", ok, len(r.Views))
	}
	if v.Rows == nil {
		t.Error("an added view with no rows must have an empty, not nil, Rows (JSON [] not null)")
	}

	called := 0
	detail := func() []report.Section { called++; return []report.Section{{Title: "D"}} }
	row := report.NewRow(detail, report.Text("a"), report.TextTone("b", report.ToneCrit), report.Text(""))
	r.AddView(report.View{ID: "extra", Label: "Replaced", Rows: []report.Row{row}})
	if len(r.Views) != n+1 {
		t.Fatalf("re-adding an ID changed the view count to %d", len(r.Views))
	}
	v, _ = r.View("extra")
	if v.Label != "Replaced" {
		t.Errorf("re-adding an ID did not replace the view: label %q", v.Label)
	}
	if called != 0 {
		t.Error("detail was built before it was asked for")
	}
	secs, ok := r.RowDetail("extra", 0)
	if !ok || called != 1 || secs[0].Title != "D" {
		t.Errorf("RowDetail: ok=%v called=%d secs=%v", ok, called, secs)
	}
	cells := v.Rows[0].Cells
	if cells[0].Text != "a" || cells[1].Tone != report.ToneCrit || cells[2].Text != report.Dash {
		t.Errorf("cells = %+v", cells)
	}
	if s := r.Summaries()[n]; s.ID != "extra" || s.Count != 1 {
		t.Errorf("summary of added view = %+v", s)
	}

	// Replacing a built-in view keeps its place in the sidebar.
	r.AddView(report.View{ID: "vms", Label: "Mine"})
	if r.Views[0].Label != "Mine" || len(r.Views) != n+1 {
		t.Errorf("replacing vms: first view %q, %d views", r.Views[0].Label, len(r.Views))
	}

	if got := report.NewRow(nil).Detail(); len(got) != 0 {
		t.Errorf("NewRow(nil) detail = %v, want none", got)
	}
	secsFn := report.Sections(report.Section{Title: "X", Fields: report.Fields("k1", "v1", "k2", "")})
	got := secsFn()
	if len(got) != 1 || len(got[0].Fields) != 2 || got[0].Fields[0] != (report.Field{Label: "k1", Value: "v1"}) {
		t.Errorf("Sections/Fields = %+v", got)
	}
}

func TestExportedFormatters(t *testing.T) {
	ts := time.Date(2026, 3, 4, 5, 6, 0, 0, time.UTC)
	vm := &inventory.VM{Tools: inventory.Tools{Status: "notInstalled"}}
	for _, c := range []struct{ name, got, want string }{
		{"FormatTime", report.FormatTime(ts), "2026-03-04 05:06 UTC"},
		{"FormatTime zero", report.FormatTime(time.Time{}), report.Dash},
		{"FormatDate", report.FormatDate(ts), "2026-03-04"},
		{"FormatDate zero", report.FormatDate(time.Time{}), report.Dash},
		{"FormatBytes", report.FormatBytes(3 * gib / 2), "1.5 GiB"},
		{"FormatBytes small", report.FormatBytes(512), "512 B"},
		{"FormatBytes zero", report.FormatBytes(0), "0 B"},
		{"FormatMB", report.FormatMB(2048), "2 GiB"},
		{"FormatMHz", report.FormatMHz(2400), "2400 MHz"},
		{"FormatMHz GHz", report.FormatMHz(24000), "24 GHz"},
		{"FormatLimitMHz", report.FormatLimitMHz(-1), "Unlimited"},
		{"FormatLimitMHz set", report.FormatLimitMHz(500), "500 MHz"},
		{"FormatLimitMB", report.FormatLimitMB(-1), "Unlimited"},
		{"FormatLimitMB set", report.FormatLimitMB(1024), "1 GiB"},
		{"YesNo", report.YesNo(true) + report.YesNo(false), "YesNo"},
		{"OnOff", report.OnOff(true) + report.OnOff(false), "EnabledDisabled"},
		{"JoinOr", report.JoinOr([]string{"a", "b"}), "a, b"},
		{"JoinOr none", report.JoinOr(nil), report.Dash},
		{"ClusterName", report.ClusterName("c1"), "c1"},
		{"ClusterName standalone", report.ClusterName(""), "Standalone"},
		{"DRSLabel off", report.DRSLabel(&inventory.Cluster{}), "Disabled"},
		{"DRSLabel manual", report.DRSLabel(&inventory.Cluster{DRSEnabled: true, DRSBehavior: "manual"}), "Manual"},
		{"DRSLabel full", report.DRSLabel(&inventory.Cluster{DRSEnabled: true, DRSBehavior: "fullyAutomated"}), "Fully automated"},
		{"EVCMode", report.EVCMode(""), "Disabled"},
		{"PowerLabel template", report.PowerLabel("poweredOff", true), "Template"},
		{"PowerLabel on", report.PowerLabel("poweredOn", false), "On"},
		{"ToolsStatus", report.ToolsStatus(vm), "Not installed"},
	} {
		if c.got != c.want {
			t.Errorf("%s = %q, want %q", c.name, c.got, c.want)
		}
	}
	if got := report.Percent(1, 4); got != 25 {
		t.Errorf("Percent(1, 4) = %v, want 25", got)
	}
	if got := report.Percent(1, 0); got != 0 {
		t.Errorf("Percent(1, 0) = %v, want 0", got)
	}
}

// A datastore or guest partition with no capacity (inaccessible, or not
// reported) has no meaningful free %, so it must not be called full. An
// inaccessible datastore gets its own finding instead.
func TestZeroCapacityIsNotFull(t *testing.T) {
	inv := &inventory.Inventory{
		VMs: []inventory.VM{{Name: "vm1", PowerState: "poweredOn", Tools: inventory.Tools{Status: "toolsOk", RunningStatus: "guestToolsRunning", VersionStatus: "guestToolsCurrent"},
			Partitions: []inventory.Partition{{Path: "/mnt", CapacityBytes: 0, FreeBytes: 0}}}},
		Datastores: []inventory.Datastore{
			{Name: "dead", CapacityBytes: 0, UncommittedBytes: 10 * gib, Accessible: false},
			{Name: "ok", CapacityBytes: 100 * gib, FreeBytes: 50 * gib, Accessible: true},
		},
	}
	r := report.Build(inv, now)
	health, _ := r.View("health")
	var inaccessible int
	for _, row := range health.Rows {
		obj, text := row.Cells[1].Text, row.Cells[2].Text
		switch {
		case obj == "dead" && text == "Datastore is inaccessible" && row.Cells[0].Tone == report.ToneCrit:
			inaccessible++
		default:
			t.Errorf("unexpected finding: %s: %s", obj, text)
		}
	}
	if inaccessible != 1 {
		t.Errorf("%d inaccessible findings, want 1", inaccessible)
	}
	for _, k := range r.Overview.KPIs {
		if k.View != "datastores" {
			continue
		}
		if !strings.Contains(k.Sub, " 0 under 15% free") {
			t.Errorf("datastore KPI: %q", k.Sub)
		}
		for _, p := range k.Parts {
			// "dead" is inaccessible, critical as in findings; but not full.
			if p.Label != "inaccessible" && (p.Tone == report.ToneCrit || p.Tone == report.ToneWarn) {
				t.Errorf("datastore KPI part %+v", p)
			}
		}
	}
}

// An expired license is critical, worded as expired, and the findings and
// the Licenses view agree on where "expired" starts.
func TestLicenseExpiry(t *testing.T) {
	inv := &inventory.Inventory{Licenses: []inventory.License{
		{Name: "gone", Expires: now.AddDate(0, 0, -3)},
		{Name: "just-gone", Expires: now.Add(-12 * time.Hour)},
		{Name: "today", Expires: now.Add(12 * time.Hour)},
		{Name: "soon", Expires: now.AddDate(0, 0, 30)},
		{Name: "later", Expires: now.AddDate(0, 0, 200)},
	}}
	r := report.Build(inv, now)
	want := map[string]struct {
		tone report.Tone
		text string
	}{
		"gone":      {report.ToneCrit, "Expired " + now.AddDate(0, 0, -3).Format("2006-01-02")},
		"just-gone": {report.ToneCrit, "Expired " + now.Add(-12*time.Hour).Format("2006-01-02")},
		"today":     {report.ToneWarn, "Expires " + now.Add(12*time.Hour).Format("2006-01-02")},
		"soon":      {report.ToneWarn, "Expires " + now.AddDate(0, 0, 30).Format("2006-01-02")},
	}
	health, _ := r.View("health")
	got := map[string]bool{}
	for _, row := range health.Rows {
		obj := row.Cells[1].Text
		w, ok := want[obj]
		if !ok || row.Cells[0].Tone != w.tone || row.Cells[2].Text != w.text {
			t.Errorf("finding %s: %s %q", obj, row.Cells[0].Tone, row.Cells[2].Text)
		}
		got[obj] = true
	}
	if len(got) != len(want) {
		t.Errorf("findings for %v, want %d licenses", got, len(want))
	}
	for i, l := range inv.Licenses {
		tone := cellIn(t, r, "licenses", i, 4).Tone
		if w := want[l.Name].tone; tone != w && (w != "" || tone != report.ToneNone) {
			t.Errorf("licenses view %s: tone %q, want %q", l.Name, tone, w)
		}
	}
	for _, a := range r.Overview.Attention {
		if a.Severity == report.ToneCrit && a.Title != "2 licenses expired" {
			t.Errorf("overview: %q", a.Title)
		}
	}
}

// Templates are not VMs in any count, as in the totals and overview; the
// host detail shows them separately.
func TestTemplatesAreNotCountedAsVMs(t *testing.T) {
	inv := &inventory.Inventory{
		Hosts: []inventory.Host{{Name: "h1"}},
		VMs: []inventory.VM{
			{Name: "vm1", Host: "h1", PowerState: "poweredOn"},
			{Name: "tpl", Host: "h1", PowerState: "poweredOff", Template: true},
		},
	}
	r := report.Build(inv, now)
	if c := cellIn(t, r, "hosts", 0, 6); c.Text != "1" {
		t.Errorf("hosts view VMs = %q, want 1", c.Text)
	}
	detail, _ := r.RowDetail("hosts", 0)
	got := map[string]string{}
	for _, f := range detail[0].Fields {
		got[f.Label] = f.Value
	}
	if got["VMs"] != "1" || got["Templates"] != "1" {
		t.Errorf("host detail VMs %q, templates %q", got["VMs"], got["Templates"])
	}
	src, _ := r.View("source")
	for _, row := range src.Rows {
		if row.Cells[0].Text == "VMs / hosts / datastores" && row.Cells[1].Text != "1 / 1 / 0" {
			t.Errorf("source: %q", row.Cells[1].Text)
		}
	}
}

// A datastore or partition with no reported capacity has an unknown free
// space, as findings and the overview treat it: not a red 0% free, and not
// provisioned beyond its capacity.
func TestZeroCapacityShowsUnknownFree(t *testing.T) {
	inv := &inventory.Inventory{
		Clusters: []inventory.Cluster{{Name: "c1"}},
		Hosts:    []inventory.Host{{Name: "h1", Cluster: "c1"}},
		VMs: []inventory.VM{{Name: "vm1", Host: "h1", PowerState: "poweredOn",
			Partitions: []inventory.Partition{{Path: "/mnt"}}}},
		Datastores: []inventory.Datastore{{Name: "dead", UncommittedBytes: 10 * gib, Hosts: []string{"h1"}}},
	}
	r := report.Build(inv, now)
	unknown := func(name string, c report.Cell) {
		t.Helper()
		if c.Tone == report.ToneCrit || c.Tone == report.ToneWarn || strings.Contains(c.Text, "%") {
			t.Errorf("%s: %q/%q, want unknown", name, c.Text, c.Tone)
		}
	}
	unknown("datastores Free %", cellIn(t, r, "datastores", 0, 4))
	unknown("datastores Provisioned", cellIn(t, r, "datastores", 0, 5))
	unknown("partitions Free %", cellIn(t, r, "partitions", 0, 4))
	sections := func(view string) []report.Section {
		d, _ := r.RowDetail(view, 0)
		return d
	}
	for _, s := range append(sections("clusters"), sections("vms")...) {
		if s.Title == "Datastores" || s.Title == "Guest partitions" {
			unknown(s.Title+" detail", s.Rows[0][len(s.Columns)-1])
		}
	}
	for _, s := range sections("datastores") {
		for _, f := range s.Fields {
			if (f.Label == "Free" || f.Label == "Provisioned") && strings.Contains(f.Value, "%") {
				t.Errorf("datastore detail %s = %q", f.Label, f.Value)
			}
		}
	}
}

// An inaccessible datastore is critical in findings, so the overview must
// not count it as healthy even if it still reports a capacity.
func TestInaccessibleDatastoreIsNotHealthy(t *testing.T) {
	inv := &inventory.Inventory{Datastores: []inventory.Datastore{
		{Name: "down", CapacityBytes: 100 * gib, FreeBytes: 50 * gib},
		{Name: "up", CapacityBytes: 100 * gib, FreeBytes: 50 * gib, Accessible: true},
	}}
	r := report.Build(inv, now)
	for _, k := range r.Overview.KPIs {
		if k.View != "datastores" {
			continue
		}
		want := []report.Part{{Label: "healthy", N: 1, Tone: report.ToneOK}, {Label: "inaccessible", N: 1, Tone: report.ToneCrit}}
		if !slices.Equal(k.Parts, want) {
			t.Errorf("datastore KPI parts %+v, want %+v", k.Parts, want)
		}
		return
	}
	t.Error("no datastore KPI")
}

// The datastore view's VM count leaves templates out, as every other count does.
func TestDatastoreVMCountSkipsTemplates(t *testing.T) {
	inv := &inventory.Inventory{
		VMs: []inventory.VM{
			{Name: "vm1", Datastore: "ds1"},
			{Name: "tpl", Datastore: "ds1", Template: true},
		},
		Datastores: []inventory.Datastore{{Name: "ds1"}},
	}
	if c := cellIn(t, report.Build(inv, now), "datastores", 0, 7); c.Text != "1" {
		t.Errorf("datastore VMs = %q, want 1", c.Text)
	}
}

// "Memory included" comes from the collector when it knows; older scans
// without it fall back to the snapshot's power state.
func TestSnapshotMemoryIncluded(t *testing.T) {
	yes, no := true, false
	inv := &inventory.Inventory{VMs: []inventory.VM{{Name: "vm1", Snapshots: []inventory.Snapshot{
		{Name: "on-no-memory", PowerState: "poweredOn", Memory: &no},
		{Name: "on-memory", PowerState: "poweredOn", Memory: &yes},
		{Name: "old-scan-on", PowerState: "poweredOn"},
		{Name: "old-scan-off", PowerState: "poweredOff"},
	}}}}
	r := report.Build(inv, now)
	for i, want := range []string{"No", "Yes", "Yes", "No"} {
		d, _ := r.RowDetail("snapshots", i)
		for _, f := range d[0].Fields {
			if f.Label == "Memory included" && f.Value != want {
				t.Errorf("snapshot %d: memory included %q, want %q", i, f.Value, want)
			}
		}
	}
}
