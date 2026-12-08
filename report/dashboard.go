// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package report

import (
	"cmp"
	"slices"
)

// Dashboard data for the Overview's charts. Everything is a snapshot of
// this one scan: there are no trends, because scans are not kept.

// Part is one slice of a whole, drawn as a segment of a split bar.
type Part struct {
	Label string `json:"label"`
	N     int    `json:"n"`
	Tone  Tone   `json:"tone"`
}

// Bar is one row of a bar chart. Tone is empty for a plain magnitude.
type Bar struct {
	Label string `json:"label"`
	Value int    `json:"value"`
	Note  string `json:"note,omitempty"`
	Tone  Tone   `json:"tone,omitempty"`
	View  string `json:"view,omitempty"`
}

// HostLoad is one host's current CPU and memory use, in percent.
type HostLoad struct {
	Name    string `json:"name"`
	Cluster string `json:"cluster"`
	CPU     int    `json:"cpu"`
	Memory  int    `json:"memory"`
	Up      bool   `json:"up"`
}

// Dashboard holds the Overview's charts.
type Dashboard struct {
	HostLoad     []HostLoad `json:"hostLoad"`
	FindingAreas []Bar      `json:"findingAreas"`
	Datastores   []Bar      `json:"datastores"` // fullest first, Value = % used
	SnapshotAge  []Bar      `json:"snapshotAge"`
	GuestOS      []Bar      `json:"guestOs"`
	Tools        []Part     `json:"tools"`
}

const (
	topDatastores = 8
	topAreas      = 8
	topGuests     = 5
)

func (ix *index) dashboard(fs []Finding) Dashboard {
	return Dashboard{
		HostLoad:     ix.hostLoad(),
		FindingAreas: findingAreas(fs),
		Datastores:   ix.fullestDatastores(),
		SnapshotAge:  ix.snapshotAge(),
		GuestOS:      ix.guestOS(),
		Tools:        ix.toolsSplit(),
	}
}

func (ix *index) hostLoad() []HostLoad {
	out := make([]HostLoad, 0, len(ix.inv.Hosts))
	for _, h := range ix.inv.Hosts {
		out = append(out, HostLoad{
			Name: h.Name, Cluster: h.Cluster,
			CPU:    wholePct(float64(h.CPUUsageMHz), float64(h.TotalCPUMHz())),
			Memory: wholePct(float64(h.MemUsageMB*mib), float64(h.MemoryBytes)),
			Up:     h.ConnectionState == "" || h.ConnectionState == "connected",
		})
	}
	// Clusters in inventory order, as the capacity gauges list them;
	// standalone hosts last.
	rank := map[string]int{}
	for i, c := range ix.inv.Clusters {
		rank[c.Name] = i
	}
	order := func(c string) int {
		if r, ok := rank[c]; ok {
			return r
		}
		return len(rank)
	}
	slices.SortFunc(out, func(a, b HostLoad) int {
		return cmp.Or(cmp.Compare(order(a.Cluster), order(b.Cluster)), cmp.Compare(a.Name, b.Name))
	})
	return out
}

// findingAreas counts findings per view, largest first, with a tail folded
// into "Other".
func findingAreas(fs []Finding) []Bar {
	counts := map[string]int{}
	for _, f := range fs {
		counts[f.View]++
	}
	out := make([]Bar, 0, len(counts))
	for view, n := range counts {
		out = append(out, Bar{Label: viewLabel(view), Value: n, View: view})
	}
	slices.SortFunc(out, func(a, b Bar) int { return cmp.Or(cmp.Compare(b.Value, a.Value), cmp.Compare(a.Label, b.Label)) })
	return foldOther(out, topAreas)
}

// foldOther keeps the first keep bars and sums the rest into "Other".
func foldOther(bars []Bar, keep int) []Bar {
	if len(bars) <= keep+1 {
		return bars
	}
	other := Bar{Label: "Other"}
	for _, b := range bars[keep:] {
		other.Value += b.Value
	}
	return append(bars[:keep:keep], other)
}

func (ix *index) fullestDatastores() []Bar {
	out := make([]Bar, 0, len(ix.inv.Datastores))
	for _, d := range ix.inv.Datastores {
		if d.CapacityBytes <= 0 {
			continue
		}
		free := freePct(d.FreeBytes, d.CapacityBytes)
		tone := ToneOK
		switch {
		case free < 10:
			tone = ToneCrit
		case free < 15:
			tone = ToneWarn
		}
		out = append(out, Bar{
			Label: d.Name, Value: wholePct(float64(d.CapacityBytes-d.FreeBytes), float64(d.CapacityBytes)),
			Note: pctText(free) + " free", Tone: tone, View: "datastores",
		})
	}
	slices.SortFunc(out, func(a, b Bar) int { return cmp.Or(cmp.Compare(b.Value, a.Value), cmp.Compare(a.Label, b.Label)) })
	return out[:min(len(out), topDatastores)]
}

func (ix *index) snapshotAge() []Bar {
	buckets := []Bar{
		{Label: "≤ 7 days"}, {Label: "8–30 days"},
		{Label: "31–90 days", Tone: ToneCrit}, {Label: "> 90 days", Tone: ToneCrit},
	}
	for _, vm := range ix.liveVMs() {
		for _, sn := range vm.Snapshots {
			switch d := days(ix.now, sn.Created); {
			case d <= snapWarnDays:
				buckets[0].Value++
			case d <= snapCritDays:
				buckets[1].Value++
			case d <= 90:
				buckets[2].Value++
			default:
				buckets[3].Value++
			}
		}
	}
	for i := range buckets {
		buckets[i].View = "snapshots"
	}
	return buckets
}

func (ix *index) guestOS() []Bar {
	counts := map[string]int{}
	for _, vm := range ix.liveVMs() {
		counts[cmp.Or(vm.GuestOS, vm.ConfiguredOS, "Unknown")]++
	}
	out := make([]Bar, 0, len(counts))
	for os, n := range counts {
		out = append(out, Bar{Label: os, Value: n, View: "vms"})
	}
	slices.SortFunc(out, func(a, b Bar) int { return cmp.Or(cmp.Compare(b.Value, a.Value), cmp.Compare(a.Label, b.Label)) })
	return foldOther(out, topGuests)
}

// toolsSplit groups VMs by VMware Tools state, in a fixed order; empty
// groups are left out.
func (ix *index) toolsSplit() []Part {
	parts := []Part{
		{Label: "Current", Tone: ToneOK}, {Label: "Upgrade available", Tone: ToneWarn},
		{Label: "Not running", Tone: ToneCrit}, {Label: "Not installed", Tone: ToneMuted}, {Label: "VM off", Tone: ToneMuted},
		{Label: "Unknown", Tone: ToneMuted},
	}
	for _, vm := range ix.liveVMs() {
		label, tone := toolsState(vm)
		i := 0
		switch {
		case tone == ToneWarn:
			i = 1
		case tone == ToneCrit:
			i = 2
		case label == "Not installed":
			i = 3
		case label == "Unknown": // a running VM whose state wasn't reported is not off
			i = 5
		case tone == ToneMuted:
			i = 4
		}
		parts[i].N++
	}
	return nonEmpty(parts...)
}

// nonEmpty drops parts with nothing in them.
func nonEmpty(parts ...Part) []Part {
	return slices.DeleteFunc(parts, func(p Part) bool { return p.N == 0 })
}
