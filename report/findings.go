// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package report

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/burrowscope/burrowscope/inventory"
)

// Finding is one problem found in the inventory.
type Finding struct {
	Severity Tone // ToneCrit, ToneWarn or ToneMuted (info)
	Rule     string
	Object   string
	Text     string
	Fix      string
	View     string
}

// rule describes how a group of findings is summarized on the overview.
type rule struct {
	severity Tone
	view     string
	title    func(n int) string
}

var rules = map[string]rule{
	"snap-old":       {ToneCrit, "snapshots", func(n int) string { return plural(n, "snapshot", "snapshots") + " older than 30 days" }},
	"snap-aging":     {ToneWarn, "snapshots", func(n int) string { return plural(n, "snapshot", "snapshots") + " 7–30 days old" }},
	"path-dead":      {ToneCrit, "multipath", func(n int) string { return plural(n, "storage connection", "storage connections") + " with dead paths" }},
	"esxi-eos":       {ToneCrit, "builds", func(n int) string { return plural(n, "host", "hosts") + " on an unsupported ESXi version" }},
	"ds-full":        {ToneCrit, "datastores", func(n int) string { return plural(n, "datastore", "datastores") + " below 10% free" }},
	"ds-down":        {ToneCrit, "datastores", func(n int) string { return plural(n, "datastore", "datastores") + " inaccessible" }},
	"guest-full":     {ToneCrit, "partitions", func(n int) string { return plural(n, "guest partition", "guest partitions") + " below 5% free" }},
	"tools-down":     {ToneCrit, "tools", func(n int) string { return plural(n, "running VM", "running VMs") + " without VMware Tools running" }},
	"mem-swap":       {ToneCrit, "memory", func(n int) string { return plural(n, "VM is", "VMs are") + " swapping to disk" }},
	"license-lapsed": {ToneCrit, "licenses", func(n int) string { return plural(n, "license", "licenses") + " expired" }},
	"license-over":   {ToneCrit, "licenses", func(n int) string { return plural(n, "license", "licenses") + " over capacity" }},
	"host-state":     {ToneWarn, "hosts", func(n int) string { return plural(n, "host", "hosts") + " disconnected or in maintenance" }},
	"ds-low":         {ToneWarn, "datastores", func(n int) string { return plural(n, "datastore", "datastores") + " below 15% free" }},
	"ds-overprov":    {ToneWarn, "datastores", func(n int) string { return plural(n, "datastore", "datastores") + " overprovisioned" }},
	"guest-low":      {ToneWarn, "partitions", func(n int) string { return plural(n, "guest partition", "guest partitions") + " below 10% free" }},
	"tools-old":      {ToneWarn, "tools", func(n int) string { return plural(n, "VM needs", "VMs need") + " a VMware Tools upgrade" }},
	"mem-balloon":    {ToneWarn, "memory", func(n int) string { return plural(n, "VM has", "VMs have") + " ballooned memory" }},
	"host-uptime":    {ToneWarn, "hosts", func(n int) string { return plural(n, "host", "hosts") + " up for more than a year" }},
	"cpu-overcommit": {ToneWarn, "overcommit", func(n int) string { return plural(n, "cluster", "clusters") + " above 4 : 1 vCPU per core" }},
	"mem-overcommit": {ToneWarn, "overcommit", func(n int) string { return plural(n, "cluster", "clusters") + " above 1.5 : 1 memory overcommit" }},
	"media":          {ToneWarn, "media", func(n int) string { return plural(n, "VM", "VMs") + " with connected CD/DVD or USB" }},
	"license-expiry": {ToneWarn, "licenses", func(n int) string { return plural(n, "license expires", "licenses expire") + " within 90 days" }},
	"vswitch-promisc": {ToneWarn, "vswitch", func(n int) string {
		return plural(n, "standard switch", "standard switches") + " with promiscuous mode allowed"
	}},
	"orphan":    {ToneMuted, "orphans", func(n int) string { return plural(n, "orphaned file", "orphaned files") + " on datastores" }},
	"e1000":     {ToneMuted, "nics", func(n int) string { return plural(n, "VM uses", "VMs use") + " legacy E1000 adapters" }},
	"hw-behind": {ToneMuted, "hwversion", func(n int) string { return plural(n, "VM is", "VMs are") + " 4+ hardware versions behind" }},
}

func (ix *index) findings() []Finding {
	if ix.fs != nil {
		return ix.fs
	}
	out := []Finding{}
	add := func(ruleID, object, text, fix string) {
		r := rules[ruleID]
		out = append(out, Finding{Severity: r.severity, Rule: ruleID, Object: object, Text: text, Fix: fix, View: r.view})
	}

	for _, vm := range ix.liveVMs() {
		for _, sn := range vm.Snapshots {
			d := days(ix.now, sn.Created)
			switch {
			case d > snapCritDays:
				add("snap-old", vm.Name, "Snapshot “"+sn.Name+"” is "+fmtDays(d)+" old ("+fmtBytes(sn.SizeBytes)+")", "Consolidate or delete the snapshot")
			case d > snapWarnDays:
				add("snap-aging", vm.Name, "Snapshot “"+sn.Name+"” is "+fmtDays(d)+" old", "Delete it once it is no longer needed")
			}
		}
		status, tone := toolsState(vm)
		switch tone {
		case ToneCrit:
			add("tools-down", vm.Name, "VMware Tools is not running", "Start or reinstall VMware Tools in the guest")
		case ToneWarn:
			add("tools-old", vm.Name, "VMware Tools: "+lower(status), "Upgrade VMware Tools")
		}
		for _, p := range vm.Partitions {
			if p.CapacityBytes <= 0 { // not reported: no free % to judge
				continue
			}
			free := pct(float64(p.FreeBytes), float64(p.CapacityBytes))
			switch {
			case free < 5:
				add("guest-full", vm.Name, p.Path+" has "+pctString(float64(p.FreeBytes), float64(p.CapacityBytes))+" free", "Free space or grow the disk")
			case free < 10:
				add("guest-low", vm.Name, p.Path+" has "+pctString(float64(p.FreeBytes), float64(p.CapacityBytes))+" free", "Plan to free space or grow the disk")
			}
		}
		if vm.SwappedMB > 0 {
			add("mem-swap", vm.Name, fmtMB(vm.SwappedMB)+" swapped to disk", "Relieve memory pressure on the host or remove limits")
		} else if vm.BalloonedMB > 0 {
			add("mem-balloon", vm.Name, fmtMB(vm.BalloonedMB)+" ballooned", "Check host memory contention and VM limits")
		}
		if slices.ContainsFunc(vm.Media, func(m inventory.MediaDevice) bool { return m.Connected }) {
			add("media", vm.Name, "Has connected CD/DVD or USB media", "Disconnect media so vMotion and DRS can move the VM")
		}
		if slices.ContainsFunc(vm.NICs, func(n inventory.NIC) bool { return strings.HasPrefix(n.Type, "E1000") }) {
			add("e1000", vm.Name, "Uses an E1000/E1000E adapter", "Replace with VMXNET3")
		}
		if h := ix.hosts[vm.Host]; h != nil {
			if m, cur := maxHWVersion(h.Version), hwNumber(vm.HWVersion); m > 0 && cur > 0 && m-cur >= hwBehindWarn {
				add("hw-behind", vm.Name, vm.HWVersion+" on a host that supports vmx-"+strconv.Itoa(m), "Upgrade virtual hardware during a maintenance window")
			}
		}
	}

	for i := range ix.inv.Hosts {
		h := &ix.inv.Hosts[i]
		if m := esxiMajor(h.Version); m > 0 && m < minSupportedESXiMajor {
			add("esxi-eos", h.Name, "Runs ESXi "+h.Version+", which is out of general support", "Upgrade to a supported ESXi release")
		}
		if h.ConnectionState != "" && h.ConnectionState != "connected" {
			add("host-state", h.Name, "Host is "+h.ConnectionState, "Reconnect the host or remove it from inventory")
		} else if h.InMaintenance {
			add("host-state", h.Name, "Host is in maintenance mode", "Exit maintenance mode when work is done")
		}
		if d := days(ix.now, h.BootTime); d > hostUptimeDays {
			add("host-uptime", h.Name, "Up for "+fmtDays(d), "Schedule patching")
		}
		for _, mp := range h.Multipaths {
			if mp.Dead > 0 {
				add("path-dead", h.Name, plural(mp.Dead, "dead path", "dead paths")+" to "+mp.Datastore, "Check zoning, cabling and array ports")
			}
		}
		for _, s := range h.VSwitches {
			if s.Promiscuous {
				add("vswitch-promisc", h.Name, s.Name+" accepts promiscuous mode", "Set promiscuous mode to Reject unless required")
			}
		}
	}

	for _, d := range ix.inv.Datastores {
		if !d.Accessible {
			add("ds-down", d.Name, "Datastore is inaccessible", "Check storage connectivity from its hosts")
		}
		if d.CapacityBytes <= 0 { // inaccessible or not reported: no free % to judge
			continue
		}
		free := pct(float64(d.FreeBytes), float64(d.CapacityBytes))
		switch {
		case free < 10:
			add("ds-full", d.Name, pctString(float64(d.FreeBytes), float64(d.CapacityBytes))+" free", "Free space or Storage vMotion VMs away")
		case free < 15:
			add("ds-low", d.Name, pctString(float64(d.FreeBytes), float64(d.CapacityBytes))+" free", "Plan capacity")
		}
		if d.ProvisionedBytes() > d.CapacityBytes {
			add("ds-overprov", d.Name, "Provisioned "+pctString(float64(d.ProvisionedBytes()), float64(d.CapacityBytes))+" of capacity", "Watch thin-disk growth or add capacity")
		}
	}

	for i := range ix.inv.Clusters {
		c := &ix.inv.Clusters[i]
		t := ix.totals(c.Name)
		if r := float64(t.vcpu) / float64(max(t.cores, 1)); r > cpuOvercommitWarn {
			add("cpu-overcommit", c.Name, "vCPU : pCore is "+ratio(float64(t.vcpu), float64(t.cores)), "Right-size VMs or add hosts")
		}
		if r := float64(t.vramMB*mib) / float64(max(t.memBytes, 1)); r > memOvercommitWarn {
			add("mem-overcommit", c.Name, "vRAM : pRAM is "+ratio(float64(t.vramMB*mib), float64(t.memBytes)), "Right-size VM memory or add hosts")
		}
	}

	for _, l := range ix.inv.Licenses {
		if l.Total > 0 && l.Used > l.Total {
			add("license-over", l.Name, "Using "+strconv.Itoa(l.Used)+" of "+strconv.Itoa(l.Total)+" "+l.CostUnit, "Add licenses or reduce usage")
		}
		switch licenseExpiryTone(ix.now, l.Expires) {
		case ToneCrit:
			add("license-lapsed", l.Name, "Expired "+fmtDate(l.Expires), "Renew or replace the license")
		case ToneWarn:
			add("license-expiry", l.Name, "Expires "+fmtDate(l.Expires), "Renew the license")
		}
	}

	for _, f := range ix.inv.Files {
		if f.Orphan != "" {
			add("orphan", f.Datastore, f.Path+" ("+fmtBytes(f.SizeBytes)+")", "Verify it is unused, then delete it")
		}
	}

	slices.SortStableFunc(out, func(a, b Finding) int { return cmp.Compare(severityRank(a.Severity), severityRank(b.Severity)) })
	ix.fs = out
	return out
}

func severityRank(t Tone) int {
	switch t {
	case ToneCrit:
		return 0
	case ToneWarn:
		return 1
	}
	return 2
}

func severityLabel(t Tone) string {
	switch t {
	case ToneCrit:
		return "Critical"
	case ToneWarn:
		return "Warning"
	}
	return "Info"
}

// attention groups findings by rule for the overview, worst first.
func attention(fs []Finding) []Attention {
	type group struct {
		rule     string
		findings int
		objects  []string
		seen     map[string]bool
	}
	var order []*group
	byRule := map[string]*group{}
	for _, f := range fs {
		g := byRule[f.Rule]
		if g == nil {
			g = &group{rule: f.Rule, seen: map[string]bool{}}
			byRule[f.Rule] = g
			order = append(order, g)
		}
		g.findings++
		if !g.seen[f.Object] {
			g.seen[f.Object] = true
			g.objects = append(g.objects, f.Object)
		}
	}
	out := make([]Attention, 0, len(order))
	for _, g := range order {
		r := rules[g.rule]
		n := g.findings
		sub := strings.Join(g.objects[:min(len(g.objects), 3)], ", ")
		if extra := len(g.objects) - 3; extra > 0 {
			sub += " and " + strconv.Itoa(extra) + " more"
		}
		out = append(out, Attention{Severity: r.severity, Title: r.title(n), Sub: sub, View: r.view})
	}
	return out
}

func healthRows(fs []Finding) []Row {
	rows := make([]Row, 0, len(fs))
	for _, f := range fs {
		detail := []Section{{Title: "Finding", Fields: []Field{
			{Label: "Severity", Value: severityLabel(f.Severity), Tone: f.Severity},
			{Label: "Object", Value: f.Object},
			{Label: "Finding", Value: f.Text},
			{Label: "Suggested fix", Value: f.Fix},
			{Label: "Rule", Value: f.Rule},
			{Label: "Related view", Value: viewLabel(f.View)},
		}}}
		rows = append(rows, row(fixed(detail), num(severityLabel(f.Severity), float64(severityRank(f.Severity))).withTone(f.Severity),
			txt(f.Object), txt(f.Text), txt(f.Fix)))
	}
	return rows
}

func (c Cell) withTone(t Tone) Cell {
	c.Tone = t
	return c
}

// viewLabels is filled in init so findings can name views without an
// initialization cycle through specs.
var viewLabels = map[string]string{}

func init() {
	for _, s := range specs {
		viewLabels[s.id] = s.label
	}
}

func viewLabel(id string) string {
	if l, ok := viewLabels[id]; ok {
		return l
	}
	return id
}

func (ix *index) healthRows() []Row { return healthRows(ix.findings()) }
