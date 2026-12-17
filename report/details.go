// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package report

import (
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/burrowscope/burrowscope/inventory"
)

// index holds lookups shared by the view builders.
type index struct {
	inv       *inventory.Inventory
	now       time.Time
	hosts     map[string]*inventory.Host
	vmsByHost map[string][]*inventory.VM
	vmsByDS   map[string][]*inventory.VM
	vmsByPool map[string][]*inventory.VM
	vmsByNet  map[string][]*inventory.VM
	hostsByCl map[clusterKey][]*inventory.Host
	// Built once so no view loops over one list per item of another: scan
	// files are untrusted and can hold millions of entries.
	filesByDS map[string][]*inventory.DatastoreFile
	pgsBySw   map[string][]*inventory.DVPortGroup
	dsByCl    map[clusterKey][]*inventory.Datastore // datastores mounted on any host of the cluster
	fs        []Finding                             // memoized by findings()
	tot       map[clusterKey]clusterTotals          // memoized by totals()
	// clusterRefs: the vCenters (Origin) whose hosts carry cluster MoRefs.
	clusterRefs map[string]bool
}

// clusterKey identifies a cluster's hosts. A cluster name is unique only
// within a datacenter, and a combined scan holds several vCenters, so the
// vCenter (Origin) is part of the key, and so is the cluster's MoRef when
// the hosts carry it (Host.ClusterMoRef); older scans group by name. An
// empty id is the vCenter's standalone hosts.
type clusterKey struct{ origin, id string }

func hostClusterKey(h *inventory.Host) clusterKey {
	if h.ClusterMoRef != "" {
		return clusterKey{h.Origin, "ref:" + h.ClusterMoRef}
	}
	return clusterKey{h.Origin, h.Cluster}
}

// clusterKeyOf is a cluster's key, matching its hosts': by MoRef when that
// vCenter's hosts carry cluster references, else by name.
func (ix *index) clusterKeyOf(c *inventory.Cluster) clusterKey {
	if ix.clusterRefs[c.Origin] && c.MoRef != "" {
		return clusterKey{c.Origin, "ref:" + c.MoRef}
	}
	return clusterKey{c.Origin, c.Name}
}

func newIndex(inv *inventory.Inventory, now time.Time) *index {
	ix := &index{
		inv:       inv,
		now:       now,
		hosts:     map[string]*inventory.Host{},
		vmsByHost: map[string][]*inventory.VM{},
		vmsByDS:   map[string][]*inventory.VM{},
		vmsByPool: map[string][]*inventory.VM{},
		vmsByNet:  map[string][]*inventory.VM{},
		hostsByCl: map[clusterKey][]*inventory.Host{},
		filesByDS: map[string][]*inventory.DatastoreFile{},
		pgsBySw:   map[string][]*inventory.DVPortGroup{},
		dsByCl:    map[clusterKey][]*inventory.Datastore{},
		tot:       map[clusterKey]clusterTotals{},
	}
	ix.clusterRefs = map[string]bool{}
	for i := range inv.Hosts {
		if inv.Hosts[i].ClusterMoRef != "" {
			ix.clusterRefs[inv.Hosts[i].Origin] = true
		}
	}
	for i := range inv.Hosts {
		h := &inv.Hosts[i]
		ix.hosts[h.Name] = h
		ix.hostsByCl[hostClusterKey(h)] = append(ix.hostsByCl[hostClusterKey(h)], h)
	}
	for i := range inv.VMs {
		vm := &inv.VMs[i]
		ix.vmsByHost[vm.Host] = append(ix.vmsByHost[vm.Host], vm)
		ix.vmsByPool[vm.ResourcePool] = append(ix.vmsByPool[vm.ResourcePool], vm)
		seenDS := map[string]bool{vm.Datastore: true}
		if vm.Datastore != "" {
			ix.vmsByDS[vm.Datastore] = append(ix.vmsByDS[vm.Datastore], vm)
		}
		for _, d := range vm.Disks {
			if d.Datastore != "" && !seenDS[d.Datastore] {
				seenDS[d.Datastore] = true
				ix.vmsByDS[d.Datastore] = append(ix.vmsByDS[d.Datastore], vm)
			}
		}
		seenNet := map[string]bool{}
		for _, n := range vm.NICs {
			if n.Network != "" && !seenNet[n.Network] {
				seenNet[n.Network] = true
				ix.vmsByNet[n.Network] = append(ix.vmsByNet[n.Network], vm)
			}
		}
	}
	for i := range inv.Files {
		f := &inv.Files[i]
		ix.filesByDS[f.Datastore] = append(ix.filesByDS[f.Datastore], f)
	}
	for i := range inv.DVPortGroups {
		pg := &inv.DVPortGroups[i]
		ix.pgsBySw[pg.Switch] = append(ix.pgsBySw[pg.Switch], pg)
	}
	// A datastore lists its hosts by name; they are in its own vCenter. A
	// host name is unique in a vCenter, so it stands for one cluster: the
	// first host of that name, in scan order. Letting a repeated name stand
	// for every cluster with such a host would make this index datastores ×
	// clusters, which a crafted scan of a few MB turns into gigabytes.
	clusterOf := map[[2]string]clusterKey{} // origin, host name -> its cluster
	for i := range inv.Hosts {
		h := &inv.Hosts[i]
		k := [2]string{h.Origin, h.Name}
		if _, ok := clusterOf[k]; !ok {
			clusterOf[k] = hostClusterKey(h)
		}
	}
	for i := range inv.Datastores {
		ds := &inv.Datastores[i]
		seen := map[clusterKey]bool{}
		for _, name := range ds.Hosts {
			if cl, ok := clusterOf[[2]string{ds.Origin, name}]; ok && !seen[cl] {
				seen[cl] = true
				ix.dsByCl[cl] = append(ix.dsByCl[cl], ds)
			}
		}
	}
	return ix
}

func fields(pairs ...string) []Field {
	out := make([]Field, 0, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		v := pairs[i+1]
		if v == "" {
			v = dash
		}
		out = append(out, Field{Label: pairs[i], Value: v})
	}
	return out
}

// focus moves the section with the given title to the front, so the part of
// the record a view is about is the first thing in the detail panel.
func focus(secs []Section, title string) []Section {
	for i, s := range secs {
		if s.Title == title && i > 0 {
			out := make([]Section, 0, len(secs))
			out = append(out, s)
			out = append(out, secs[:i]...)
			return append(out, secs[i+1:]...)
		}
	}
	return secs
}

func toolsState(vm *inventory.VM) (string, Tone) {
	t := vm.Tools
	switch {
	case vm.Template:
		return "Template", ToneMuted
	case t.Status == "notInstalled" || t.VersionStatus == "guestToolsNotInstalled":
		return "Not installed", ToneMuted
	case vm.PoweredOn() && (t.Status == "notRunning" || t.RunningStatus == "guestToolsNotRunning"):
		return "Not running", ToneCrit
	}
	switch t.VersionStatus {
	case "guestToolsCurrent", "guestToolsSupportedNew": // SupportedNew: newer than the host bundles, still supported
		return "Current", ToneOK
	case "guestToolsTooNew": // too new to work correctly with this host
		return "Too new for host", ToneWarn
	case "guestToolsUnmanaged":
		return "Guest managed", ToneOK
	case "guestToolsNeedUpgrade", "guestToolsSupportedOld":
		return "Upgrade available", ToneWarn
	case "guestToolsTooOld", "guestToolsBlacklisted":
		return "Outdated", ToneWarn
	}
	if !vm.PoweredOn() {
		return "Not running", ToneMuted
	}
	return "Unknown", ToneMuted
}

func (ix *index) vmDetail(vm *inventory.VM) []Section {
	tools, _ := toolsState(vm)
	guest := vm.GuestOS
	if guest == "" {
		guest = vm.ConfiguredOS
	}
	uptime := ""
	if vm.PoweredOn() && !vm.BootTime.IsZero() {
		uptime = fmtDays(days(ix.now, vm.BootTime))
	}
	secs := []Section{
		{Title: "General", Fields: fields(
			"Power", powerCell(vm.PowerState, vm.Template).Text,
			"Host", vm.Host,
			"Cluster", vm.Cluster,
			"Resource pool", vm.ResourcePool,
			"Folder", vm.Folder,
			"Guest OS (reported)", guest,
			"Guest OS (configured)", vm.ConfiguredOS,
			"Guest hostname", vm.GuestHostname,
			"Primary IP", vm.PrimaryIP,
			"Uptime", uptime,
			"Annotation", vm.Annotation,
		)},
		{Title: "Configuration", Fields: fields(
			"Hardware version", vm.HWVersion,
			"Firmware", vm.Firmware,
			"Changed block tracking", onOff(vm.CBTEnabled),
			"Last config change", fmtTime(vm.ConfigChanged),
			"VMX file", vm.VMXPath,
			"BIOS UUID", vm.UUID,
			"Instance UUID", vm.InstanceUUID,
			"Managed object ID", vm.MoRef,
		)},
		{Title: "CPU", Fields: fields(
			"vCPU", strconv.Itoa(vm.VCPU),
			"Sockets × cores", sockets(vm)+" × "+strconv.Itoa(max(vm.CoresPerSocket, 1)),
			"Reservation", fmtMHz(vm.CPUReservationMHz),
			"Limit", fmtLimitMHz(vm.CPULimitMHz),
			"Shares", vm.CPUShares,
			"Hot add", onOff(vm.CPUHotAdd),
			"Current usage", fmtMHz(vm.CPUUsageMHz),
		)},
		{Title: "Memory", Fields: fields(
			"Configured", fmtMB(vm.MemoryMB),
			"Active", fmtMB(vm.ActiveMemMB),
			"Ballooned", fmtMB(vm.BalloonedMB),
			"Swapped", fmtMB(vm.SwappedMB),
			"Reservation", fmtMB(vm.MemReservationMB),
			"Limit", fmtLimitMB(vm.MemLimitMB),
			"Shares", vm.MemShares,
			"Hot add", onOff(vm.MemHotAdd),
		)},
		{Title: "VMware Tools", Fields: fields(
			"Status", tools,
			"Version", vm.Tools.Version,
			"Running", vm.Tools.RunningStatus,
			"Upgrade policy", vm.Tools.UpgradePolicy,
		)},
		ix.vmDisksSection(vm),
		vmNICsSection(vm),
		vmPartitionsSection(vm),
		ix.vmSnapshotsSection(vm),
		vmMediaSection(vm),
	}
	return secs
}

func sockets(vm *inventory.VM) string {
	cps := max(vm.CoresPerSocket, 1)
	return strconv.Itoa(max(vm.VCPU/cps, 1))
}

func (ix *index) vmDisksSection(vm *inventory.VM) Section {
	s := Section{
		Title:   "Virtual disks",
		Columns: []string{"Disk", "Capacity", "Thin", "Datastore", "Controller", "Mode", "File"},
		Empty:   "No virtual disks",
	}
	var capacity int64
	for _, d := range vm.Disks {
		capacity += d.CapacityBytes
		s.Rows = append(s.Rows, []Cell{txt(d.Label), bytesCell(d.CapacityBytes), txt(yesNo(d.Thin)), txt(d.Datastore), txt(d.Controller), txt(diskMode(d)), txt(d.FileName)})
	}
	// The Capacity column totals the disks; the VM's provisioned space
	// also counts snapshots and swap, so it is shown beside it, not in it.
	s.Rows = append(s.Rows, []Cell{txt("Total"), bytesCell(capacity), txt(""),
		txt("In use: " + fmtBytes(vm.UsedBytes) + " · provisioned: " + fmtBytes(vm.ProvisionedBytes)), txt(""), txt(""), txt("")})
	return s
}

func diskMode(d inventory.Disk) string {
	if d.RDM != "" {
		return "RDM (" + d.RDM + ")"
	}
	return d.Mode
}

func vmNICsSection(vm *inventory.VM) Section {
	s := Section{Title: "Network adapters", Columns: []string{"Adapter", "Type", "Network", "MAC", "Connected", "IP addresses"}, Empty: "No network adapters"}
	for _, n := range vm.NICs {
		s.Rows = append(s.Rows, []Cell{txt(n.Label), txt(n.Type), txt(n.Network), txt(n.MAC), connectedCell(n.Connected), txt(joinOr(n.IPs))})
	}
	return s
}

func connectedCell(b bool) Cell {
	if b {
		return toned("Yes", ToneOK)
	}
	return toned("No", ToneMuted)
}

func vmPartitionsSection(vm *inventory.VM) Section {
	s := Section{Title: "Guest partitions", Columns: []string{"Path", "Capacity", "Free", "Free %"}, Empty: "Not reported (VMware Tools not running?)"}
	for _, p := range vm.Partitions {
		s.Rows = append(s.Rows, []Cell{txt(p.Path), bytesCell(p.CapacityBytes), bytesCell(p.FreeBytes), freePctCell(p.FreeBytes, p.CapacityBytes, 5, 10)})
	}
	return s
}

// freePctCell is free space as a percentage of capacity, toned against
// the crit and warn thresholds. With no capacity reported (an inaccessible
// datastore, a partition the guest doesn't size) free space is unknown,
// not 0%, as findings and the overview also treat it.
func freePctCell(free, capacity int64, crit, warn float64) Cell {
	if capacity <= 0 {
		return toned("Unknown", ToneMuted)
	}
	p := freePct(free, capacity)
	c := measure(pctText(p), p, UnitPercent)
	c.Tone = freeTone(p, crit, warn)
	return c
}

// freePct is free space in percent, floored to one decimal so the text
// never reads at a threshold it is under: 9.96% free shows as 9.9%, not
// 10%. Thresholds are whole percents, so the floored value is under one
// exactly when the exact value is.
func freePct(free, capacity int64) float64 {
	return math.Floor(pct(float64(free), float64(capacity))*10) / 10
}

// provisionedPct is a datastore's provisioned space in percent of its
// capacity, rounded up to one decimal so one over capacity never reads
// as 100%.
func provisionedPct(d *inventory.Datastore) float64 {
	return math.Ceil(pct(float64(d.ProvisionedBytes()), float64(d.CapacityBytes))*10) / 10
}

// pctText shows a percent with one decimal, dropping ".0".
func pctText(p float64) string {
	return strings.TrimSuffix(strconv.FormatFloat(p, 'f', 1, 64), ".0") + "%"
}

func freeTone(free, crit, warn float64) Tone {
	switch {
	case free < crit:
		return ToneCrit
	case free < warn:
		return ToneWarn
	}
	return ToneOK
}

func (ix *index) vmSnapshotsSection(vm *inventory.VM) Section {
	s := Section{Title: "Snapshots", Columns: []string{"Snapshot", "Created", "Age", "Size", "Quiesced", "Current"}, Empty: "No snapshots"}
	for _, sn := range vm.Snapshots {
		s.Rows = append(s.Rows, []Cell{txt(sn.Name), dateCell(sn.Created), ix.snapAgeCell(sn), bytesCell(sn.SizeBytes), txt(yesNo(sn.Quiesced)), txt(yesNo(sn.Current))})
	}
	return s
}

func (ix *index) snapAgeCell(sn inventory.Snapshot) Cell {
	d := days(ix.now, sn.Created)
	c := daysCell(d)
	switch {
	case d > snapCritDays:
		c.Tone = ToneCrit
	case d > snapWarnDays:
		c.Tone = ToneWarn
	default:
		c.Tone = ToneOK
	}
	return c
}

func vmMediaSection(vm *inventory.VM) Section {
	s := Section{Title: "CD/DVD & USB", Columns: []string{"Device", "Type", "Backing", "Connected"}, Empty: "No CD/DVD or USB devices"}
	for _, m := range vm.Media {
		s.Rows = append(s.Rows, []Cell{txt(m.Label), txt(m.Type), txt(m.Backing), mediaConnectedCell(m.Connected)})
	}
	return s
}

func mediaConnectedCell(b bool) Cell {
	if b {
		return toned("Yes", ToneWarn)
	}
	return toned("No", ToneMuted)
}

func (ix *index) hostDetail(h *inventory.Host) []Section {
	uptime := ""
	if !h.BootTime.IsZero() {
		uptime = fmtDays(days(ix.now, h.BootTime))
	}
	nVMs, nTemplates := ix.hostVMCounts(h.Name)
	secs := []Section{
		{Title: "General", Fields: fields(
			"Cluster", clusterName(h.Cluster),
			"Version", h.FullName,
			"Build", h.Build,
			"Connection", h.ConnectionState,
			"Power", h.PowerState,
			"Maintenance mode", yesNo(h.InMaintenance),
			"Boot time", fmtTime(h.BootTime),
			"Uptime", uptime,
			"VMs", strconv.Itoa(nVMs),
			"Templates", strconv.Itoa(nTemplates),
			"NTP servers", joinOr(h.NTPServers),
			"DNS servers", joinOr(h.DNSServers),
			"Managed object ID", h.MoRef,
		)},
		{Title: "Hardware", Fields: fields(
			"Vendor", h.Vendor,
			"Model", h.Model,
			"Serial number", h.Serial,
			"BIOS", h.BIOSVersion+" ("+fmtDate(h.BIOSDate)+")",
			"CPU model", h.CPUModel,
			"Sockets / cores / threads", strconv.Itoa(h.CPUSockets)+" / "+strconv.Itoa(h.CPUCores)+" / "+strconv.Itoa(h.CPUThreads),
			"Core speed", fmtMHz(h.CPUMHz),
			"Memory", fmtBytes(h.MemoryBytes),
		)},
		{Title: "Usage", Fields: fields(
			"CPU", fmtMHz(h.CPUUsageMHz)+" of "+fmtMHz(h.TotalCPUMHz())+" ("+pctString(float64(h.CPUUsageMHz), float64(h.TotalCPUMHz()))+")",
			"Memory", fmtMB(h.MemUsageMB)+" of "+fmtBytes(h.MemoryBytes)+" ("+pctString(float64(h.MemUsageMB*mib), float64(h.MemoryBytes))+")",
		)},
	}

	nics := Section{Title: "Physical NICs", Columns: []string{"NIC", "Driver", "Speed", "Switch", "MAC"}, Empty: "None reported"}
	for _, n := range h.NICs {
		nics.Rows = append(nics.Rows, []Cell{txt(n.Device), txt(n.Driver), nicSpeedCell(n), txt(n.Switch), txt(n.MAC)})
	}
	vmk := Section{Title: "VMkernel adapters", Columns: []string{"Adapter", "Port group", "IP", "MTU", "Services"}, Empty: "None reported"}
	for _, k := range h.VMKernels {
		vmk.Rows = append(vmk.Rows, []Cell{txt(k.Device), txt(k.PortGroup), txt(k.IP), intCell(int64(k.MTU)), txt(joinOr(k.Services))})
	}
	hba := Section{Title: "Storage adapters", Columns: []string{"Device", "Type", "Model", "Driver", "WWN / IQN"}, Empty: "None reported"}
	for _, a := range h.HBAs {
		hba.Rows = append(hba.Rows, []Cell{txt(a.Device), txt(a.Type), txt(a.Model), txt(a.Driver), txt(a.WWN)})
	}
	mp := Section{Title: "Storage paths", Columns: []string{"Datastore", "LUN", "Policy", "Paths", "State"}, Empty: "None reported"}
	for _, m := range h.Multipaths {
		mp.Rows = append(mp.Rows, []Cell{txt(m.Datastore), txt(m.LUN), txt(m.Policy), intCell(int64(m.Paths)), pathStateCell(m)})
	}
	vms := Section{Title: "Virtual machines", Columns: []string{"VM", "Power", "vCPU", "Memory"}, Empty: "No VMs on this host"}
	for _, vm := range ix.vmsByHost[h.Name] {
		vms.Rows = append(vms.Rows, []Cell{txt(vm.Name), powerCell(vm.PowerState, vm.Template), intCell(int64(vm.VCPU)), mbCell(vm.MemoryMB)})
	}
	return append(secs, nics, vmk, hba, mp, vms)
}

// hostVMCounts splits a host's VMs from its templates, which every total
// and the overview leave out of VM counts.
func (ix *index) hostVMCounts(host string) (vms, templates int) {
	for _, vm := range ix.vmsByHost[host] {
		if vm.Template {
			templates++
		} else {
			vms++
		}
	}
	return vms, templates
}

func clusterName(c string) string {
	if c == "" {
		return "Standalone"
	}
	return c
}

func pctString(part, whole float64) string {
	return strconv.FormatFloat(pct(part, whole), 'f', 0, 64) + "%"
}

func nicSpeedCell(n inventory.HostNIC) Cell {
	if n.SpeedMbps == 0 {
		return toned("Link down", ToneCrit)
	}
	// 'g' keeps 2.5 GbE as "2.5 Gb/s" and 10 GbE as "10 Gb/s".
	s := strconv.FormatFloat(float64(n.SpeedMbps)/1000, 'g', -1, 64) + " Gb/s"
	if n.SpeedMbps < 1000 {
		s = strconv.Itoa(n.SpeedMbps) + " Mb/s"
	}
	c := measure(s, float64(n.SpeedMbps), UnitMbps)
	if n.SpeedMbps < 10000 {
		c.Tone = ToneWarn
	}
	return c
}

func pathStateCell(m inventory.Multipath) Cell {
	switch {
	case m.Dead > 0:
		return toned(plural(m.Dead, "dead path", "dead paths"), ToneCrit)
	case m.Active == 0:
		return toned("No active path", ToneCrit)
	}
	return toned(strconv.Itoa(m.Active)+" of "+strconv.Itoa(m.Paths)+" active", ToneOK)
}

func vmListSection(title string, vms []*inventory.VM, empty string) Section {
	s := Section{Title: title, Columns: []string{"VM", "Power", "Host", "Provisioned"}, Empty: empty}
	for _, vm := range vms {
		s.Rows = append(s.Rows, []Cell{txt(vm.Name), powerCell(vm.PowerState, vm.Template), txt(vm.Host), bytesCell(vm.ProvisionedBytes)})
	}
	return s
}

func hostListSection(hosts []*inventory.Host) Section {
	s := Section{Title: "Hosts", Columns: []string{"Host", "Version", "CPU used", "Memory used", "State"}, Empty: "No hosts"}
	for _, h := range hosts {
		state := h.ConnectionState
		if h.InMaintenance {
			state = "maintenance"
		}
		s.Rows = append(s.Rows, []Cell{
			txt(h.Name), txt(h.Version),
			measure(pctString(float64(h.CPUUsageMHz), float64(h.TotalCPUMHz())), pct(float64(h.CPUUsageMHz), float64(h.TotalCPUMHz())), UnitPercent),
			measure(pctString(float64(h.MemUsageMB*mib), float64(h.MemoryBytes)), pct(float64(h.MemUsageMB*mib), float64(h.MemoryBytes)), UnitPercent),
			txt(state),
		})
	}
	return s
}

func lower(s string) string { return strings.ToLower(s) }
