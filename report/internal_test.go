// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package report

import (
	"strconv"
	"testing"
	"time"

	"github.com/burrowscope/burrowscope/inventory"
)

func TestMaxHWVersion(t *testing.T) {
	for esxi, want := range map[string]int{
		"9.0": 22, "8.0.3": 21, "8.0": 20, "7.0.3": 19, "7.0.1": 18, "7.0": 17,
		"6.7.0": 15, "6.5.0": 13, "6.0.0": 0, "garbage": 0, "": 0,
	} {
		if got := maxHWVersion(esxi); got != want {
			t.Errorf("maxHWVersion(%q) = %d, want %d", esxi, got, want)
		}
	}
}

func TestSmallHelpers(t *testing.T) {
	if got := viewLabel("no-such-view"); got != "no-such-view" {
		t.Errorf("viewLabel of an unknown ID = %q, want the ID", got)
	}
	if got := viewLabel("vms"); got != "Virtual machines" {
		t.Errorf("viewLabel(vms) = %q", got)
	}
	if got := fmtDays(1) + "/" + fmtDays(3); got != "1 day/3 days" {
		t.Errorf("fmtDays = %q", got)
	}
	secs := []Section{{Title: "A"}, {Title: "B"}}
	if got := focus(secs, "missing"); got[0].Title != "A" || len(got) != 2 {
		t.Errorf("focus on a missing title reordered: %v", got)
	}
	if got := focus(secs, "B"); got[0].Title != "B" || got[1].Title != "A" {
		t.Errorf("focus(B) = %v", got)
	}
}

func TestNICSpeedKeepsFractions(t *testing.T) {
	for mbps, want := range map[int]string{0: "Link down", 100: "100 Mb/s", 1000: "1 Gb/s", 2500: "2.5 Gb/s", 25000: "25 Gb/s", 100000: "100 Gb/s"} {
		if got := nicSpeedCell(inventory.HostNIC{SpeedMbps: mbps}).Text; got != want {
			t.Errorf("nicSpeedCell(%d) = %q, want %q", mbps, got, want)
		}
	}
}

// A date cell keeps its zone's offset, so an export can write the day the
// cell's text shows.
func TestDateCellKeepsItsZoneOffset(t *testing.T) {
	at := time.Date(2026, 12, 14, 20, 0, 0, 0, time.FixedZone("EST", -5*3600))
	c := dateCell(at)
	if c.Text != "2026-12-14" || c.Unit != UnitDate || c.Num == nil || *c.Num != float64(at.Unix()) || c.Offset != -5*3600 {
		t.Errorf("dateCell = %+v (num %v)", c, c.Num)
	}
}

// A crafted scan gives thousands of hosts one name, each in its own
// cluster, and lists that name on every datastore. A host name is unique
// in a vCenter, so the name stands for one cluster (the first in scan
// order): the datastore index stays the size of the datastores' host
// lists, not datastores × clusters (which ran a 2 MB file out of memory).
func TestDatastoresPerClusterDontMultiply(t *testing.T) {
	const hosts, datastores = 2000, 500
	inv := &inventory.Inventory{}
	for i := range hosts {
		inv.Hosts = append(inv.Hosts, inventory.Host{Name: "x", ClusterMoRef: "domain-c" + strconv.Itoa(i)})
	}
	for range datastores {
		inv.Datastores = append(inv.Datastores, inventory.Datastore{Hosts: []string{"x", "x", "x"}})
	}
	ix := newIndex(inv, time.Now())
	total := 0
	for _, dss := range ix.dsByCl {
		total += len(dss)
	}
	if total != datastores {
		t.Fatalf("datastore index has %d entries, want %d (one cluster per host name)", total, datastores)
	}
	if got := len(ix.dsByCl[hostClusterKey(&inv.Hosts[0])]); got != datastores {
		t.Fatalf("the first host's cluster has %d datastores, want %d", got, datastores)
	}
}
