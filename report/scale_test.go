// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

package report_test

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/burrowscope/burrowscope/inventory"
	"github.com/burrowscope/burrowscope/report"
)

// A crafted scan must not make report building cross-multiply lists
// (datastores × files, switches × port groups, clusters × VMs/datastores).
// Before indexing, this inventory took many minutes to build; now ~2 s.
// Under the race detector it is shrunk and only checks correctness.
func TestBuildScalesLinearly(t *testing.T) {
	n := 20_000
	if raceEnabled {
		n = 2_000
	}
	inv := &inventory.Inventory{SchemaVersion: inventory.SchemaVersion}
	for i := range n {
		s := strconv.Itoa(i)
		inv.Clusters = append(inv.Clusters, inventory.Cluster{Name: "c" + s})
		inv.Hosts = append(inv.Hosts, inventory.Host{Name: "h" + s, Cluster: "c" + s})
		inv.VMs = append(inv.VMs, inventory.VM{Name: "vm" + s, Host: "h" + s})
		inv.Datastores = append(inv.Datastores, inventory.Datastore{Name: "ds" + s, Hosts: []string{"h" + s}})
		inv.DVSwitches = append(inv.DVSwitches, inventory.DVSwitch{Name: "sw" + s})
		for j := range 10 {
			inv.Files = append(inv.Files, inventory.DatastoreFile{Datastore: "ds" + s, Path: s + "/" + strconv.Itoa(j) + ".vmdk"})
			inv.DVPortGroups = append(inv.DVPortGroups, inventory.DVPortGroup{Name: "pg" + strconv.Itoa(j), Switch: "sw" + s})
		}
	}
	start := time.Now()
	r := report.Build(inv, now)
	if took := time.Since(start); !raceEnabled && took > 30*time.Second {
		t.Errorf("Build took %v", took)
	}
	if v, ok := r.View("datastores"); !ok || len(v.Rows) != n {
		t.Fatalf("datastores view: %v %d", ok, len(v.Rows))
	}
}

// Overview attention groups one finding per VM; with many distinct VMs it
// must not search each group's object list for every finding.
func TestAttentionScalesLinearly(t *testing.T) {
	n := 200_000
	if raceEnabled {
		n = 20_000
	}
	inv := &inventory.Inventory{SchemaVersion: inventory.SchemaVersion}
	for i := range n {
		inv.VMs = append(inv.VMs, inventory.VM{Name: "vm" + strconv.Itoa(i), NICs: []inventory.NIC{{Type: "E1000"}}})
	}
	start := time.Now()
	r := report.Build(inv, now)
	if took := time.Since(start); !raceEnabled && took > 5*time.Second {
		t.Errorf("Build took %v", took)
	}
	for _, a := range r.Overview.Attention {
		if a.View == "nics" {
			if !strings.Contains(a.Title, strconv.Itoa(n)) || !strings.HasSuffix(a.Sub, "and "+strconv.Itoa(n-3)+" more") {
				t.Errorf("E1000 attention = %+v", a)
			}
			return
		}
	}
	t.Error("no E1000 attention item")
}
