// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

package report_test

import (
	"strconv"
	"testing"

	"github.com/burrowscope/burrowscope/demo"
	"github.com/burrowscope/burrowscope/report"
)

// The dashboard's numbers must agree with each other and with the KPIs.
func TestDashboardIsConsistent(t *testing.T) {
	inv := demo.Inventory(now)
	ov := report.Build(inv, now).Overview
	d := ov.Dashboard

	for _, k := range ov.KPIs {
		total := 0
		for _, p := range k.Parts {
			if p.N <= 0 {
				t.Errorf("%s: empty part %q", k.Label, p.Label)
			}
			total += p.N
		}
		if strconv.Itoa(total) != k.Value {
			t.Errorf("%s: parts sum to %d, value %s", k.Label, total, k.Value)
		}
	}

	live := 0
	for _, vm := range inv.VMs {
		if !vm.Template {
			live++
		}
	}
	sum := func(parts []report.Part) (n int) {
		for _, p := range parts {
			n += p.N
		}
		return n
	}
	sumBars := func(bars []report.Bar) (n int) {
		for _, b := range bars {
			n += b.Value
		}
		return n
	}
	if got := sum(d.Tools); got != live {
		t.Errorf("tools split covers %d VMs, want %d", got, live)
	}
	if got := sumBars(d.GuestOS); got != live {
		t.Errorf("guest OS bars cover %d VMs, want %d", got, live)
	}
	if got := sumBars(d.FindingAreas); got != ov.Findings {
		t.Errorf("finding areas sum to %d, want %d", got, ov.Findings)
	}
	if len(d.HostLoad) != len(inv.Hosts) {
		t.Errorf("host load has %d hosts, want %d", len(d.HostLoad), len(inv.Hosts))
	}
	if len(d.Datastores) == 0 || len(d.Datastores) > 8 {
		t.Fatalf("datastores: %d", len(d.Datastores))
	}
	for i := 1; i < len(d.Datastores); i++ {
		if d.Datastores[i].Value > d.Datastores[i-1].Value {
			t.Errorf("datastores not fullest first: %+v", d.Datastores)
		}
	}
	if d.Datastores[0].Tone != report.ToneCrit {
		t.Errorf("demo's fullest datastore should be critical: %+v", d.Datastores[0])
	}
	snaps, _ := strconv.Atoi(ov.KPIs[3].Value)
	if got := sumBars(d.SnapshotAge); got != snaps {
		t.Errorf("snapshot ages sum to %d, want %d", got, snaps)
	}
}
