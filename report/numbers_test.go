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

// raised lists the findings of one rule as "object: text".
func raised(r *report.Report, rule string) []string {
	health, _ := r.View("health")
	var out []string
	for _, row := range health.Rows {
		for _, s := range row.Detail() {
			if slices.ContainsFunc(s.Fields, func(f report.Field) bool { return f.Label == "Rule" && f.Value == rule }) {
				out = append(out, row.Cells[1].Text+": "+row.Cells[2].Text)
			}
		}
	}
	return out
}

func columnTexts(t *testing.T, r *report.Report, view string, col int) []string {
	t.Helper()
	v, ok := r.View(view)
	if !ok {
		t.Fatalf("no view %q", view)
	}
	var out []string
	for _, row := range v.Rows {
		out = append(out, row.Cells[col].Text)
	}
	return out
}

// Two vCenters of a combined scan each have a cluster "Prod" of 4 hosts;
// only the first runs VMs. Each must be counted on its own.
func TestSameNamedClustersAreNotMerged(t *testing.T) {
	inv := &inventory.Inventory{}
	for _, origin := range []string{"vc1", "vc2"} {
		inv.Clusters = append(inv.Clusters, inventory.Cluster{Origin: origin, Name: "Prod", Hosts: 4})
		for i := range 4 {
			inv.Hosts = append(inv.Hosts, inventory.Host{
				Origin: origin, Name: origin + "-esx" + string(rune('1'+i)), Cluster: "Prod",
				CPUCores: 8, MemoryBytes: 64 * gib, CPUMHz: 2000, CPUUsageMHz: 1000,
			})
		}
		inv.Datastores = append(inv.Datastores, inventory.Datastore{
			Origin: origin, Name: "ds", CapacityBytes: 100 * gib, FreeBytes: 50 * gib, Accessible: true,
			Hosts: []string{origin + "-esx1"},
		})
	}
	// 200 vCPU on 32 cores is 6.2 : 1; blended over 64 cores it is 3.1 : 1.
	for i := range 4 {
		inv.VMs = append(inv.VMs, inventory.VM{Origin: "vc1", Name: "vm" + string(rune('1'+i)), Host: "vc1-esx1", PowerState: "poweredOn", VCPU: 50, MemoryMB: 1024})
	}
	r := report.Build(inv, now)

	if got := columnTexts(t, r, "clusters", 2); !slices.Equal(got, []string{"4", "0"}) {
		t.Errorf("clusters VMs = %v, want [4 0]", got)
	}
	if got := columnTexts(t, r, "clusters", 6); !slices.Equal(got, []string{"6.2 : 1", "0.0 : 1"}) {
		t.Errorf("clusters vCPU : pCore = %v, want [6.2 : 1, 0.0 : 1]", got)
	}
	if got := columnTexts(t, r, "overcommit", 1); !slices.Equal(got, []string{"6.2 : 1", "0.0 : 1"}) {
		t.Errorf("overcommit vCPU : pCore = %v", got)
	}
	if got := raised(r, "cpu-overcommit"); !slices.Equal(got, []string{"Prod: vCPU : pCore is 6.2 : 1"}) {
		t.Errorf("cpu-overcommit = %v, want one finding at 6.2 : 1", got)
	}
	for i, c := range r.Overview.Clusters {
		if !strings.HasPrefix(c.Meta, "4 hosts") {
			t.Errorf("overview cluster %d: %q, want 4 hosts", i, c.Meta)
		}
	}
}

// Within one vCenter, two "Prod" clusters in different datacenters are
// told apart by the cluster each host names by reference; an older scan
// without the reference keeps grouping by name.
func TestSameNamedClustersInOneVCenter(t *testing.T) {
	build := func(withRefs bool) *report.Report {
		inv := &inventory.Inventory{}
		for _, ref := range []string{"domain-c1", "domain-c2"} {
			inv.Clusters = append(inv.Clusters, inventory.Cluster{Name: "Prod", MoRef: ref, Hosts: 2})
			for i := range 2 {
				h := inventory.Host{Name: ref + "-esx" + string(rune('1'+i)), Cluster: "Prod", CPUCores: 8, MemoryBytes: 64 * gib}
				if withRefs {
					h.ClusterMoRef = ref
				}
				inv.Hosts = append(inv.Hosts, h)
			}
		}
		for i := range 4 {
			inv.VMs = append(inv.VMs, inventory.VM{Name: "vm" + string(rune('1'+i)), Host: "domain-c1-esx1", PowerState: "poweredOn", VCPU: 40, MemoryMB: 1024})
		}
		return report.Build(inv, now)
	}
	if got := columnTexts(t, build(true), "clusters", 2); !slices.Equal(got, []string{"4", "0"}) {
		t.Errorf("with cluster references, VMs per cluster = %v, want [4 0]", got)
	}
	if got := columnTexts(t, build(false), "clusters", 2); !slices.Equal(got, []string{"4", "4"}) {
		t.Errorf("an older scan groups by name as before: %v", got)
	}
}

// A scan of standalone ESXi hosts still gets its overcommit ratios.
func TestStandaloneHostsGetRatios(t *testing.T) {
	inv := &inventory.Inventory{
		Hosts: []inventory.Host{{Name: "esx1", CPUCores: 4, MemoryBytes: 8 * gib}},
		VMs:   []inventory.VM{{Name: "vm1", Host: "esx1", PowerState: "poweredOn", VCPU: 20, MemoryMB: 16 * 1024}},
	}
	r := report.Build(inv, now)

	if got := columnTexts(t, r, "overcommit", 0); !slices.Equal(got, []string{"(standalone hosts)"}) {
		t.Fatalf("overcommit rows = %v", got)
	}
	if got := cellIn(t, r, "overcommit", 0, 1).Text; got != "5.0 : 1" {
		t.Errorf("standalone vCPU : pCore = %q, want 5.0 : 1", got)
	}
	if got := cellIn(t, r, "overcommit", 0, 2).Text; got != "2.0 : 1" {
		t.Errorf("standalone vRAM : pRAM = %q, want 2.0 : 1", got)
	}
	if got := columnTexts(t, r, "clusters", 6); !slices.Equal(got, []string{"5.0 : 1"}) {
		t.Errorf("clusters vCPU : pCore = %v", got)
	}
	if len(raised(r, "cpu-overcommit")) != 1 || len(raised(r, "mem-overcommit")) != 1 {
		t.Errorf("standalone overcommit findings: cpu %v, mem %v", raised(r, "cpu-overcommit"), raised(r, "mem-overcommit"))
	}
	if secs, _ := r.RowDetail("clusters", 0); len(secs) == 0 {
		t.Error("standalone cluster row has no detail")
	}
}

func TestToolsVersionStatuses(t *testing.T) {
	for status, want := range map[string]string{
		"guestToolsCurrent":      "Current",
		"guestToolsSupportedNew": "Current",
		"guestToolsUnmanaged":    "Guest managed",
		"guestToolsNeedUpgrade":  "Upgrade available",
		"guestToolsSupportedOld": "Upgrade available",
		"guestToolsTooOld":       "Outdated",
		"guestToolsBlacklisted":  "Outdated",
		"guestToolsTooNew":       "Too new for host",
		"guestToolsNotInstalled": "Not installed",
		"":                       "Unknown",
	} {
		vm := &inventory.VM{PowerState: "poweredOn", Tools: inventory.Tools{VersionStatus: status}}
		if got := report.ToolsStatus(vm); got != want {
			t.Errorf("%q: got %q, want %q", status, got, want)
		}
	}
}

// A running VM whose Tools state is unknown is not "VM off".
func TestToolsSplitKeepsUnknownApart(t *testing.T) {
	inv := &inventory.Inventory{VMs: []inventory.VM{
		{Name: "on", PowerState: "poweredOn"},
		{Name: "off", PowerState: "poweredOff"},
	}}
	got := map[string]int{}
	for _, p := range report.Build(inv, now).Overview.Dashboard.Tools {
		got[p.Label] = p.N
	}
	if got["Unknown"] != 1 || got["VM off"] != 1 {
		t.Errorf("tools split = %v, want 1 Unknown and 1 VM off", got)
	}
}

// 9.6% free is under 10%: the text must not round it up to "10%".
func TestFreePercentNeverContradictsThreshold(t *testing.T) {
	inv := &inventory.Inventory{
		Datastores: []inventory.Datastore{
			{Name: "full", CapacityBytes: 1000 * gib, FreeBytes: 96 * gib, Accessible: true},
			{Name: "low", CapacityBytes: 1000 * gib, FreeBytes: 149*gib + gib/2, Accessible: true},
			{Name: "over", CapacityBytes: 1000 * gib, FreeBytes: 500 * gib, UncommittedBytes: 500*gib + gib/5, Accessible: true},
		},
		VMs: []inventory.VM{{Name: "vm", PowerState: "poweredOn", Partitions: []inventory.Partition{
			{Path: "C:", CapacityBytes: 1000 * gib, FreeBytes: 49*gib + gib*7/10},
			{Path: "D:", CapacityBytes: 1000 * gib, FreeBytes: 99*gib + gib*7/10},
		}}},
	}
	r := report.Build(inv, now)

	for rule, want := range map[string]string{
		"ds-full":     "full: 9.6% free",
		"ds-low":      "low: 14.9% free",
		"ds-overprov": "over: Provisioned 100.1% of capacity",
		"guest-full":  "vm: C: has 4.9% free",
		"guest-low":   "vm: D: has 9.9% free",
	} {
		if got := raised(r, rule); !slices.Equal(got, []string{want}) {
			t.Errorf("%s = %v, want [%s]", rule, got, want)
		}
	}
	if got := columnTexts(t, r, "datastores", 4); !slices.Equal(got, []string{"9.6%", "14.9%", "50%"}) {
		t.Errorf("datastores Free %% = %v", got)
	}
	if got := columnTexts(t, r, "partitions", 4); !slices.Equal(got, []string{"4.9%", "9.9%"}) {
		t.Errorf("partitions Free %% = %v", got)
	}
	if got := r.Overview.Dashboard.Datastores[0].Note; got != "9.6% free" {
		t.Errorf("fullest datastore note = %q", got)
	}
}

// A thin 500 GiB disk holding 20 GiB: the space a powered-off VM holds is
// what it uses, and the disk table's total is the disks' capacity.
func TestSpaceHeldIsInUseNotProvisioned(t *testing.T) {
	inv := &inventory.Inventory{VMs: []inventory.VM{{
		Name: "old", PowerState: "poweredOff",
		ProvisionedBytes: 504 * gib, UsedBytes: 20 * gib,
		Disks: []inventory.Disk{{Label: "Hard disk 1", CapacityBytes: 500 * gib, Thin: true}},
	}}}
	r := report.Build(inv, now)

	v, _ := r.View("poweredoff")
	in, prov := slices.Index(v.Columns, "In use"), slices.Index(v.Columns, "Provisioned")
	if in < 0 || prov < 0 {
		t.Fatalf("poweredoff columns = %v, want In use and Provisioned", v.Columns)
	}
	if got := v.Rows[0].Cells[in].Text; got != "20 GiB" {
		t.Errorf("In use = %q, want 20 GiB", got)
	}
	if got := v.Rows[0].Cells[prov].Text; got != "504 GiB" {
		t.Errorf("Provisioned = %q, want 504 GiB", got)
	}

	vms, _ := r.View("vms")
	if i := slices.Index(vms.Columns, "In use"); i < 0 || vms.Rows[0].Cells[i].Text != "20 GiB" {
		t.Errorf("vms: no In use column showing 20 GiB (columns %v)", vms.Columns)
	}

	secs, _ := r.RowDetail("vms", 0)
	for _, s := range secs {
		if s.Title == "Virtual disks" {
			total := s.Rows[len(s.Rows)-1]
			if total[0].Text != "Total" || total[1].Text != "500 GiB" {
				t.Errorf("disk total = %q %q, want Total 500 GiB", total[0].Text, total[1].Text)
			}
		}
	}
}

// The Overview's "off" count and the Powered-off view list the same VMs.
func TestOffCountMatchesPoweredOffView(t *testing.T) {
	inv := &inventory.Inventory{VMs: []inventory.VM{
		{Name: "on", PowerState: "poweredOn"},
		{Name: "off", PowerState: "poweredOff"},
		{Name: "sus", PowerState: "suspended"},
	}}
	r := report.Build(inv, now)
	v, _ := r.View("poweredoff")
	var off int
	for _, p := range r.Overview.KPIs[0].Parts {
		if p.Tone == report.ToneMuted {
			off += p.N
		}
	}
	if off != len(v.Rows) {
		t.Errorf("overview counts %d off, Powered-off view lists %d", off, len(v.Rows))
	}
	if sub := r.Overview.KPIs[0].Sub; !strings.Contains(sub, "2 off or suspended") {
		t.Errorf("VM tile sub = %q, want it to say off or suspended", sub)
	}
}

// snap-aging fires for d > 7 whole days, so its title must say 8–30.
func TestSnapAgingTitleMatchesTrigger(t *testing.T) {
	inv := &inventory.Inventory{VMs: []inventory.VM{{Name: "vm", PowerState: "poweredOn", Snapshots: []inventory.Snapshot{
		{Name: "seven", Created: now.Add(-7*24*time.Hour - time.Hour)},
		{Name: "eight", Created: now.Add(-8*24*time.Hour - time.Hour)},
	}}}}
	r := report.Build(inv, now)
	if got := raised(r, "snap-aging"); len(got) != 1 || !strings.Contains(got[0], "eight") {
		t.Errorf("snap-aging = %v, want only the 8-day snapshot", got)
	}
	for _, a := range r.Overview.Attention {
		if a.View == "snapshots" && a.Title != "1 snapshot 8–30 days old" {
			t.Errorf("snap-aging title = %q", a.Title)
		}
	}
}

// An unknown (zero) boot time shows as a dash wherever uptime is shown.
func TestZeroBootTimeIsDash(t *testing.T) {
	inv := &inventory.Inventory{
		Hosts: []inventory.Host{{Name: "esx1"}},
		VMs:   []inventory.VM{{Name: "vm", Host: "esx1", PowerState: "poweredOn"}},
	}
	r := report.Build(inv, now)
	if got := cellIn(t, r, "hosts", 0, 7).Text; got != report.Dash {
		t.Errorf("hosts Uptime = %q, want a dash", got)
	}
	for _, view := range []string{"hosts", "vms"} {
		secs, _ := r.RowDetail(view, 0)
		for _, f := range secs[0].Fields {
			if f.Label == "Uptime" && f.Value != report.Dash {
				t.Errorf("%s detail Uptime = %q, want a dash", view, f.Value)
			}
		}
	}
}

// A datastore two vCenters both mount (the same URL, such as NFS) is one
// datastore's space: a combined scan's overview counts its capacity once.
func TestSharedDatastoreSpaceCountedOnce(t *testing.T) {
	inv := &inventory.Inventory{Sources: []inventory.Source{{Server: "vc1", InstanceID: "vc1"}, {Server: "vc2", InstanceID: "vc2"}}}
	for _, o := range []string{"vc1", "vc2"} {
		inv.Datastores = append(inv.Datastores, inventory.Datastore{Origin: o, Name: "nfs", URL: "ds:///vmfs/volumes/nfs-1/", CapacityBytes: 100 * gib, FreeBytes: 50 * gib, Accessible: true})
	}
	inv.Datastores = append(inv.Datastores, inventory.Datastore{Origin: "vc1", Name: "local", URL: "ds:///vmfs/volumes/local-1/", CapacityBytes: 100 * gib, FreeBytes: 100 * gib, Accessible: true})
	r := report.Build(inv, now)
	for _, k := range r.Overview.KPIs {
		if k.View == "datastores" && !strings.HasPrefix(k.Sub, "25% used") {
			t.Errorf("datastores KPI %q, want 25%% used (the shared one counted once)", k.Sub)
		}
	}
}
