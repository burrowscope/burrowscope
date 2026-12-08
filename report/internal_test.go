// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package report

import (
	"testing"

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
