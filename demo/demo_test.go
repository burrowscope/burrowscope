// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package demo

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/burrowscope/burrowscope/inventory"
)

var now = time.Date(2026, 10, 30, 14, 0, 0, 0, time.UTC)

func TestInventoryIsAValidScan(t *testing.T) {
	inv := Inventory(now)
	if err := inv.Check(); err != nil {
		t.Fatal(err)
	}
	if inv.Source.Kind != inventory.SourceDemo || !inv.Source.CollectedAt.Equal(now) {
		t.Errorf("source: %+v", inv.Source)
	}
}

func TestInventoryIsDeterministic(t *testing.T) {
	a := Inventory(now)
	// The same instant in another zone, with a fraction of a second, is the
	// same inventory: it is built in UTC, to the second.
	b := Inventory(now.Add(400 * time.Millisecond).In(time.FixedZone("UTC+5", 5*3600)))
	if !reflect.DeepEqual(a, b) {
		t.Error("two inventories for the same time differ")
	}
	if c := Inventory(now.AddDate(0, 0, 1)); reflect.DeepEqual(a, c) {
		t.Error("the inventory does not move with the clock")
	}
}

// The website and the docs quote the demo's size, so a change here is a
// change there too.
func TestInventoryCounts(t *testing.T) {
	inv := Inventory(now)
	templates, on := 0, 0
	for _, vm := range inv.VMs {
		if vm.Template {
			templates++
		}
		if vm.PoweredOn() {
			on++
		}
	}
	for what, c := range map[string][2]int{
		"clusters":      {len(inv.Clusters), 3},
		"hosts":         {len(inv.Hosts), 18},
		"VMs":           {len(inv.VMs) - templates, 45},
		"templates":     {templates, 1},
		"powered on":    {on, 42},
		"datastores":    {len(inv.Datastores), 5},
		"pools":         {len(inv.ResourcePools), 4},
		"dv switches":   {len(inv.DVSwitches), 2},
		"dv portgroups": {len(inv.DVPortGroups), 7},
		"licenses":      {len(inv.Licenses), 3},
	} {
		if c[0] != c[1] {
			t.Errorf("%s: %d, want %d", what, c[0], c[1])
		}
	}
}

// Everything an object points at exists, so every view's links resolve.
func TestInventoryReferences(t *testing.T) {
	inv := Inventory(now)
	clusters, hosts, datastores, networks := set(), set(), set(), set("VM Network")
	for _, c := range inv.Clusters {
		clusters[c.Name] = true
	}
	for _, d := range inv.Datastores {
		datastores[d.Name] = true
		if d.FreeBytes > d.CapacityBytes {
			t.Errorf("datastore %s: more free than capacity", d.Name)
		}
	}
	for _, pg := range inv.DVPortGroups {
		networks[pg.Name] = true
	}
	hostMoRefs, macs := set(), set()
	for _, h := range inv.Hosts {
		hosts[h.Name] = true
		unique(t, hostMoRefs, "host MoRef", h.MoRef)
		if !clusters[h.Cluster] {
			t.Errorf("host %s: unknown cluster %q", h.Name, h.Cluster)
		}
		for _, n := range h.NICs {
			unique(t, macs, "MAC", n.MAC)
		}
		for _, m := range h.Multipaths {
			if !datastores[m.Datastore] {
				t.Errorf("host %s: path to unknown datastore %q", h.Name, m.Datastore)
			}
		}
	}
	names, moRefs, ips := set(), set(), set()
	for _, vm := range inv.VMs {
		unique(t, names, "VM name", vm.Name)
		unique(t, moRefs, "VM MoRef", vm.MoRef)
		if vm.PrimaryIP != "" {
			unique(t, ips, "IP", vm.PrimaryIP)
		}
		if !hosts[vm.Host] || !clusters[vm.Cluster] || !datastores[vm.Datastore] {
			t.Errorf("VM %s: host %q, cluster %q, datastore %q", vm.Name, vm.Host, vm.Cluster, vm.Datastore)
		}
		for _, n := range vm.NICs {
			unique(t, macs, "MAC", n.MAC)
			if !networks[n.Network] {
				t.Errorf("VM %s: unknown network %q", vm.Name, n.Network)
			}
		}
		var disks int64
		for _, d := range vm.Disks {
			disks += d.CapacityBytes
			if !datastores[d.Datastore] {
				t.Errorf("VM %s: disk on unknown datastore %q", vm.Name, d.Datastore)
			}
		}
		if vm.UsedBytes > disks || vm.ProvisionedBytes < disks {
			t.Errorf("VM %s: used %d, provisioned %d, disks %d", vm.Name, vm.UsedBytes, vm.ProvisionedBytes, disks)
		}
		for _, p := range vm.Partitions {
			if p.FreeBytes < 0 || p.FreeBytes > p.CapacityBytes {
				t.Errorf("VM %s: partition %s has %d free of %d", vm.Name, p.Path, p.FreeBytes, p.CapacityBytes)
			}
		}
		for _, s := range vm.Snapshots {
			if !s.Created.Before(now) {
				t.Errorf("VM %s: snapshot %q from the future", vm.Name, s.Name)
			}
		}
	}
	for _, f := range inv.Files {
		if !datastores[f.Datastore] {
			t.Errorf("file %s: unknown datastore %q", f.Path, f.Datastore)
		}
	}
}

// Totals kept on clusters, pools, datastores and switches agree with the
// objects they count.
func TestInventoryTotals(t *testing.T) {
	inv := Inventory(now)
	for _, c := range inv.Clusters {
		var hosts, cores int
		var mem int64
		for _, h := range inv.Hosts {
			if h.Cluster == c.Name {
				hosts++
				cores += h.CPUCores
				mem += h.MemoryBytes
			}
		}
		if c.Hosts != hosts || c.CPUCores != cores || c.TotalMemBytes != mem {
			t.Errorf("cluster %s: %d hosts, %d cores, %d bytes; counted %d, %d, %d", c.Name, c.Hosts, c.CPUCores, c.TotalMemBytes, hosts, cores, mem)
		}
	}
	pooled, inPools := 0, 0
	for _, vm := range inv.VMs {
		if vm.ResourcePool != "" {
			pooled++
		}
	}
	for _, p := range inv.ResourcePools {
		inPools += p.VMs
	}
	if inPools != pooled || pooled == 0 {
		t.Errorf("pools hold %d VMs, %d VMs are in a pool", inPools, pooled)
	}
	onDatastores := 0
	for _, d := range inv.Datastores {
		onDatastores += d.VMCount
	}
	if onDatastores != len(inv.VMs) {
		t.Errorf("datastores hold %d VMs of %d", onDatastores, len(inv.VMs))
	}
	if inv.DVSwitches[0].Hosts != countHosts(inv, "Prod-A")+countHosts(inv, "Prod-B") || inv.DVSwitches[1].Hosts != countHosts(inv, "Dev") {
		t.Errorf("switch host counts %d, %d", inv.DVSwitches[0].Hosts, inv.DVSwitches[1].Hosts)
	}
}

// The problems the demo exists to show (the findings on the overview).
func TestInventoryStories(t *testing.T) {
	inv := Inventory(now)
	vms := map[string]inventory.VM{}
	for _, vm := range inv.VMs {
		vms[vm.Name] = vm
	}
	hosts := map[string]inventory.Host{}
	for _, h := range inv.Hosts {
		hosts[strings.TrimSuffix(h.Name, ".demo.local")] = h
	}

	if s := vms["sql-prod-01"].Snapshots; len(s) != 1 || now.Sub(s[0].Created) != 79*24*time.Hour {
		t.Errorf("sql-prod-01 snapshots: %+v", s)
	}
	if s := vms["app-erp-01"].Snapshots; len(s) != 2 || s[1].Parent != s[0].Name || !s[1].Current {
		t.Errorf("app-erp-01 snapshot chain: %+v", s)
	}
	if vm := vms["build-agent-07"]; vm.PoweredOn() || vm.Tools.Status != "toolsNotInstalled" || vm.PrimaryIP != "" || len(vm.Partitions) != 0 {
		t.Errorf("build-agent-07 should be off without tools: %+v", vm)
	}
	if vm := vms["old-crm-01"]; vm.NICs[0].Type != "E1000" || vm.HWVersion != "vmx-11" || len(vm.Media) != 2 {
		t.Errorf("old-crm-01: NIC %s, %s, media %d", vm.NICs[0].Type, vm.HWVersion, len(vm.Media))
	}
	if vm := vms["file-01"]; vm.Datastore != "ds-prod-nl-01" {
		t.Errorf("file-01's big disk should put it on the NL datastore, got %s", vm.Datastore)
	}
	if !hosts["esx18"].InMaintenance {
		t.Error("esx18 is not in maintenance")
	}
	if h := hosts["esx07"]; h.VMKernels[1].MTU != 1500 || h.NICs[1].SpeedMbps != 1000 || h.Multipaths[0].Policy != "VMW_PSP_MRU" {
		t.Errorf("esx07: vMotion MTU %d, vmnic1 %d Mbps, policy %s", h.VMKernels[1].MTU, h.NICs[1].SpeedMbps, h.Multipaths[0].Policy)
	}
	if m := hosts["esx08"].Multipaths[1]; m.Dead != 2 {
		t.Errorf("esx08 should have dead paths: %+v", m)
	}
	if !hosts["esx15"].VSwitches[0].Promiscuous || hosts["esx15"].PortGroups[1].VLAN == hosts["esx16"].PortGroups[1].VLAN {
		t.Error("esx15 should be promiscuous with a mismatched VLAN")
	}
	versions := set()
	for _, h := range inv.Hosts {
		versions[h.Version] = true
		if h.Build == "" {
			t.Errorf("%s: no build for %s", h.Name, h.Version)
		}
	}
	if len(versions) != 4 {
		t.Errorf("ESXi versions %v, want a mix of 4", versions)
	}

	orphans := 0
	for _, f := range inv.Files {
		if f.Orphan != "" {
			orphans++
		}
	}
	if orphans != 4 {
		t.Errorf("%d orphaned files, want 4", orphans)
	}
	for _, l := range inv.Licenses {
		if strings.Contains(l.MaskedKey, "DEMO0") {
			t.Errorf("license key not masked: %s", l.MaskedKey)
		}
	}
	if exp := inv.Licenses[2].Expires; !exp.Equal(now.AddDate(0, 0, 60)) {
		t.Errorf("vSAN license expires %v", exp)
	}
}

// Each disk and snapshot has its file, at the path the VM names.
func TestInventoryFiles(t *testing.T) {
	inv := Inventory(now)
	files := set()
	for _, f := range inv.Files {
		files[f.Datastore+"|"+f.Path] = true
	}
	for _, vm := range inv.VMs {
		for _, d := range vm.Disks {
			if !files[d.Datastore+"|"+trimDS(d.FileName)] {
				t.Errorf("VM %s: no file for %s", vm.Name, d.FileName)
			}
		}
		if len(vm.Snapshots) > 0 && !files[vm.Datastore+"|"+vm.Name+"/"+vm.Name+"-000001.vmdk"] {
			t.Errorf("VM %s: no snapshot delta file", vm.Name)
		}
	}
}

func TestTrimDS(t *testing.T) {
	for in, want := range map[string]string{
		"[ds-dev-01] vm/vm.vmdk": "vm/vm.vmdk",
		"vm/vm.vmdk":             "vm/vm.vmdk", // no datastore prefix
		"[ds]":                   "[ds]",       // nothing after the bracket
		"":                       "",
	} {
		if got := trimDS(in); got != want {
			t.Errorf("trimDS(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClusterDefsByName(t *testing.T) {
	if c := clusterDefsByName("Dev"); c.name != "Dev" {
		t.Errorf("Dev: %s", c.name)
	}
	if c := clusterDefsByName("nope"); c.name != clusterDefs[0].name {
		t.Errorf("unknown name: %s, want the first cluster", c.name)
	}
	for _, c := range clusterDefs {
		if len(c.versions) != len(c.hosts) {
			t.Errorf("%s: %d versions for %d hosts", c.name, len(c.versions), len(c.hosts))
		}
	}
}

func set(items ...string) map[string]bool {
	m := map[string]bool{}
	for _, s := range items {
		m[s] = true
	}
	return m
}

func unique(t *testing.T, seen map[string]bool, what, v string) {
	t.Helper()
	if seen[v] {
		t.Errorf("duplicate %s %q", what, v)
	}
	seen[v] = true
}

func countHosts(inv *inventory.Inventory, cluster string) int {
	n := 0
	for _, h := range inv.Hosts {
		if h.Cluster == cluster {
			n++
		}
	}
	return n
}
