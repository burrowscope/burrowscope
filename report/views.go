// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package report

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/burrowscope/burrowscope/inventory"
)

// View groups, in sidebar order.
const (
	GroupCompute    = "Compute"
	GroupStorage    = "Storage"
	GroupNetwork    = "Network"
	GroupHealth     = "Health & hygiene"
	GroupCompliance = "Compliance"
)

const (
	snapWarnDays      = 7
	snapCritDays      = 30
	hostUptimeDays    = 365
	cpuOvercommitWarn = 4.0
	memOvercommitWarn = 1.5
	hwBehindWarn      = 4
	licenseExpiryDays = 90
	// minSupportedESXiMajor is the oldest ESXi major version still in VMware
	// general support. ESXi 7.0 left general support on 2025-10-02.
	minSupportedESXiMajor = 8
)

type spec struct {
	id, group, label, tab, desc string
	cols                        []string
	build                       func(*index) []Row
}

var specs = []spec{
	// Compute
	{"vms", GroupCompute, "Virtual machines", "vInfo",
		"Every VM with power state, placement, size, guest OS and Tools state. The starting point for most audits and migration plans.",
		[]string{"Name", "Power", "Cluster", "Host", "vCPU", "Memory", "Provisioned", "In use", "Guest OS", "Tools"}, (*index).vmRows},
	{"cpu", GroupCompute, "vCPU allocation", "vCPU",
		"Sockets, cores, reservations and limits per VM. Find oversized VMs and odd socket layouts.",
		[]string{"VM", "vCPU", "Sockets", "Cores/socket", "Reservation", "Limit", "Shares", "Hot add", "Usage"}, (*index).cpuRows},
	{"memory", GroupCompute, "Memory allocation", "vMemory",
		"Configured vs. active memory, ballooning and swapping. Ballooned or swapped memory means host contention.",
		[]string{"VM", "Configured", "Active", "Ballooned", "Swapped", "Reservation", "Limit"}, (*index).memoryRows},
	{"hosts", GroupCompute, "ESXi hosts", "vHost",
		"Hardware, CPU, memory, VM count and uptime for every host.",
		[]string{"Host", "Cluster", "Model", "CPU", "Cores", "Memory", "VMs", "Uptime", "State"}, (*index).hostRows},
	{"clusters", GroupCompute, "Clusters", "vCluster",
		"HA, DRS and EVC settings per cluster, with host and VM counts.",
		[]string{"Cluster", "Hosts", "VMs", "HA", "DRS", "EVC mode", "vCPU : pCore"}, (*index).clusterRows},
	{"pools", GroupCompute, "Resource pools", "vRP",
		"Shares, limits and reservations per pool. Limits here quietly throttle every VM inside.",
		[]string{"Pool", "Cluster", "CPU shares", "Mem shares", "CPU limit", "Mem reservation", "VMs"}, (*index).poolRows},

	// Storage
	{"disks", GroupStorage, "Virtual disks", "vDisk",
		"Every virtual disk with size, thin/thick, datastore, controller and disk mode.",
		[]string{"VM", "Disk", "Capacity", "Thin", "Datastore", "Controller", "Mode"}, (*index).diskRows},
	{"partitions", GroupStorage, "Guest partitions", "vPartition",
		"Free space inside the guest OS, reported by VMware Tools. Catches full drives before the application does.",
		[]string{"VM", "Path", "Capacity", "Free", "Free %"}, (*index).partitionRows},
	{"datastores", GroupStorage, "Datastores", "vDatastore",
		"Capacity, free space and provisioned space. Provisioned above capacity means thin disks can fill the datastore.",
		[]string{"Name", "Type", "Capacity", "Free", "Free %", "Provisioned", "Hosts", "VMs"}, (*index).datastoreRows},
	{"hba", GroupStorage, "Host HBAs", "vHBA",
		"Fibre Channel, iSCSI and SAS adapters with drivers and WWNs/IQNs — what the storage team asks for.",
		[]string{"Host", "Device", "Type", "Model", "Driver", "WWN / IQN", "Status"}, (*index).hbaRows},
	{"multipath", GroupStorage, "Multipathing", "vMultiPath",
		"Path policy and path state for every host-to-datastore connection.",
		[]string{"Host", "Datastore", "LUN", "Policy", "Paths", "Active", "State"}, (*index).multipathRows},
	{"files", GroupStorage, "Datastore files", "vFileInfo",
		"Every file on every datastore: disks, snapshot deltas, ISOs, logs.",
		[]string{"Datastore", "Path", "Type", "Size", "Modified"}, (*index).fileRows},

	// Network
	{"nics", GroupNetwork, "VM network adapters", "vNetwork",
		"Adapter type, network, MAC and IP for every VM NIC. Spot legacy E1000s and disconnected NICs.",
		[]string{"VM", "Adapter", "Type", "Network", "MAC", "Connected", "IPv4"}, (*index).nicRows},
	{"vswitch", GroupNetwork, "Standard switches", "vSwitch",
		"vSwitch ports, MTU, uplinks and security policy on each host.",
		[]string{"Host", "Switch", "Ports", "MTU", "Uplinks", "Promiscuous", "MAC changes", "Forged transmits"}, (*index).vswitchRows},
	{"portgroups", GroupNetwork, "Port groups & VLANs", "vPort",
		"Standard port groups with VLAN IDs per host. Mismatched VLANs between hosts break vMotion.",
		[]string{"Host", "Port group", "Switch", "VLAN", "Active uplinks"}, (*index).portGroupRows},
	{"dvswitch", GroupNetwork, "Distributed switches", "dvSwitch",
		"Version, member hosts, MTU and Network I/O Control per distributed switch.",
		[]string{"Switch", "Version", "Hosts", "MTU", "Uplinks", "NIOC", "Port groups"}, (*index).dvSwitchRows},
	{"dvport", GroupNetwork, "Distributed port groups", "dvPort",
		"VLAN, port count, binding and teaming per distributed port group.",
		[]string{"Port group", "Switch", "VLAN", "Ports", "Binding", "Teaming"}, (*index).dvPortRows},
	{"vmk", GroupNetwork, "VMkernel adapters", "vSC_VMK",
		"Management, vMotion and storage interfaces with IPs, services and MTU.",
		[]string{"Host", "Adapter", "Port group", "IP", "Services", "MTU"}, (*index).vmkRows},
	{"hostnics", GroupNetwork, "Host physical NICs", "vNIC",
		"Physical uplinks with driver, link speed and duplex. Finds the one slow port in a fast cluster.",
		[]string{"Host", "NIC", "Driver", "Speed", "Duplex", "Switch", "MAC"}, (*index).hostNICRows},

	// Health & hygiene
	{"snapshots", GroupHealth, "Snapshots", "vSnapshot",
		"Every snapshot with age and size. Old snapshots grow without limit and slow the VM down.",
		[]string{"VM", "Snapshot", "Created", "Age", "Size", "Quiesced"}, (*index).snapshotRows},
	{"tools", GroupHealth, "VMware Tools", "vTools",
		"Tools status, version and upgrade policy. Tools drive guest IPs, quiesced backups and clean shutdowns.",
		[]string{"VM", "Status", "Version", "Upgrade policy", "Guest OS"}, (*index).toolsRows},
	{"orphans", GroupHealth, "Orphaned files", "vHealth",
		"Disks and VM configuration files that no VM or template in this vCenter uses. Usually space you can reclaim — verify before deleting: " +
			"another vCenter or a standalone host may share the datastore. vSAN and vVols datastores are not checked.",
		[]string{"Datastore", "File", "Size", "Modified", "Reason"}, (*index).orphanRows},
	{"health", GroupHealth, "Health checks", "vHealth",
		"Every finding in one list, worst first, each with a suggested fix.",
		[]string{"Severity", "Object", "Finding", "Suggested fix"}, (*index).healthRows},
	{"media", GroupHealth, "Connected CD/DVD & USB", "vCD · vUSB",
		"Mounted ISOs and passthrough devices. Connected media blocks vMotion and DRS.",
		[]string{"VM", "Device", "Type", "Backing", "Connected"}, (*index).mediaRows},
	{"hwversion", GroupHealth, "VM hardware versions", "vInfo",
		"Virtual hardware version vs. the newest the VM's host supports.",
		[]string{"VM", "HW version", "Host max", "Cluster", "Upgrade"}, (*index).hwRows},
	{"overcommit", GroupHealth, "Overcommitment", "derived",
		"CPU, memory and storage ratios per cluster, computed from VM, host and datastore data.",
		[]string{"Cluster", "vCPU : pCore", "vRAM : pRAM", "Provisioned : capacity", "Status"}, (*index).overcommitRows},
	{"poweredoff", GroupHealth, "Powered-off VMs", "vInfo",
		"VMs that are off or suspended and the datastore space they use (In use; Provisioned also counts what thin disks may grow to). Old configuration changes hint at forgotten VMs.",
		[]string{"VM", "Power", "Last config change", "In use", "Provisioned", "Datastore", "Annotation"}, (*index).poweredOffRows},

	// Compliance
	{"licenses", GroupCompliance, "Licenses", "vLicense",
		"License editions, usage against capacity and expiry dates. Keys are masked.",
		[]string{"Product", "Key", "Used", "Total", "Expires"}, (*index).licenseRows},
	{"builds", GroupCompliance, "ESXi versions & builds", "vHost",
		"Version and build per host against the support baseline.",
		[]string{"Host", "Version", "Build", "Cluster", "Status"}, (*index).buildRows},
	{"source", GroupCompliance, "vCenter details", "vSource",
		"What was scanned, when, and with which API — the cover page of every export.",
		[]string{"Property", "Value"}, (*index).sourceRows},
}

// row makes a table row; detail runs only when the row is opened.
func row(detail func() []Section, cells ...Cell) Row { return Row{Cells: cells, detail: detail} }

// fixed is a detail that is already built.
func fixed(secs []Section) func() []Section { return func() []Section { return secs } }

func (ix *index) liveVMs() []*inventory.VM {
	out := make([]*inventory.VM, 0, len(ix.inv.VMs))
	for i := range ix.inv.VMs {
		if !ix.inv.VMs[i].Template {
			out = append(out, &ix.inv.VMs[i])
		}
	}
	return out
}

// ---- Compute ----

func (ix *index) vmRows() []Row {
	var rows []Row
	for i := range ix.inv.VMs {
		vm := &ix.inv.VMs[i]
		guest := vm.GuestOS
		if guest == "" {
			guest = vm.ConfiguredOS
		}
		tools, tone := toolsState(vm)
		rows = append(rows, row(func() []Section { return ix.vmDetail(vm) },
			txt(vm.Name), powerCell(vm.PowerState, vm.Template), txt(vm.Cluster), txt(vm.Host),
			intCell(int64(vm.VCPU)), mbCell(vm.MemoryMB), bytesCell(vm.ProvisionedBytes), bytesCell(vm.UsedBytes),
			txt(guest), toned(tools, tone)))
	}
	return rows
}

func (ix *index) cpuRows() []Row {
	var rows []Row
	for _, vm := range ix.liveVMs() {
		limit := txt(fmtLimitMHz(vm.CPULimitMHz))
		if vm.CPULimitMHz >= 0 {
			limit.Tone = ToneWarn
		}
		rows = append(rows, row(func() []Section { return focus(ix.vmDetail(vm), "CPU") },
			txt(vm.Name), intCell(int64(vm.VCPU)), txt(sockets(vm)), intCell(int64(max(vm.CoresPerSocket, 1))),
			mhzCell(vm.CPUReservationMHz), limit, txt(vm.CPUShares),
			txt(onOff(vm.CPUHotAdd)), mhzCell(vm.CPUUsageMHz)))
	}
	return rows
}

func (ix *index) memoryRows() []Row {
	var rows []Row
	for _, vm := range ix.liveVMs() {
		balloon := mbCell(vm.BalloonedMB)
		if vm.BalloonedMB > 0 {
			balloon.Tone = ToneWarn
		}
		swap := mbCell(vm.SwappedMB)
		if vm.SwappedMB > 0 {
			swap.Tone = ToneCrit
		}
		limit := txt(fmtLimitMB(vm.MemLimitMB))
		if vm.MemLimitMB >= 0 {
			limit.Tone = ToneWarn
		}
		rows = append(rows, row(func() []Section { return focus(ix.vmDetail(vm), "Memory") },
			txt(vm.Name), mbCell(vm.MemoryMB), mbCell(vm.ActiveMemMB),
			balloon, swap, mbCell(vm.MemReservationMB), limit))
	}
	return rows
}

func (ix *index) hostRows() []Row {
	var rows []Row
	for i := range ix.inv.Hosts {
		h := &ix.inv.Hosts[i]
		up := days(ix.now, h.BootTime)
		uptime := daysCell(up)
		if up > hostUptimeDays {
			uptime.Tone = ToneWarn
		}
		if h.BootTime.IsZero() {
			uptime = txt("")
		}
		vms, _ := ix.hostVMCounts(h.Name)
		rows = append(rows, row(func() []Section { return ix.hostDetail(h) },
			txt(h.Name), txt(clusterName(h.Cluster)), txt(h.Model), txt(h.CPUModel), intCell(int64(h.CPUCores)),
			bytesCell(h.MemoryBytes), intCell(int64(vms)), uptime, hostStateCell(h)))
	}
	return rows
}

func hostStateCell(h *inventory.Host) Cell {
	switch {
	case h.ConnectionState != "" && h.ConnectionState != "connected":
		return toned(h.ConnectionState, ToneCrit)
	case h.InMaintenance:
		return toned("Maintenance", ToneWarn)
	}
	return toned("Connected", ToneOK)
}

type clusterTotals struct {
	vms, vcpu, cores   int
	vramMB             int64
	memBytes           int64
	provisioned, dsCap int64
	dsUsed             int64
	cpuUsed, cpuCap    int64
	memUsedMB          int64
	datastores         []*inventory.Datastore
}

// standaloneLabel names the row of a vCenter's hosts outside any cluster,
// so a scan of standalone ESXi hosts still gets its ratios.
const standaloneLabel = "(standalone hosts)"

// clusterGroup is one row of the per-cluster views and findings: a
// cluster, or (c nil) one vCenter's standalone hosts.
type clusterGroup struct {
	key clusterKey
	c   *inventory.Cluster
}

func (g clusterGroup) name() string {
	if g.c == nil {
		return standaloneLabel
	}
	return g.c.Name
}

// clusterGroups lists the clusters in inventory order, then one group of
// standalone hosts per vCenter that has any.
func (ix *index) clusterGroups() []clusterGroup {
	out := make([]clusterGroup, 0, len(ix.inv.Clusters)+1)
	for i := range ix.inv.Clusters {
		c := &ix.inv.Clusters[i]
		out = append(out, clusterGroup{ix.clusterKeyOf(c), c})
	}
	seen := map[string]bool{}
	for i := range ix.inv.Hosts {
		h := &ix.inv.Hosts[i]
		if h.Cluster == "" && !seen[h.Origin] {
			seen[h.Origin] = true
			out = append(out, clusterGroup{clusterKey{h.Origin, ""}, nil})
		}
	}
	return out
}

// totals sums a cluster's hosts, VMs and datastores. It is memoized by
// key: several views and the overview ask for every cluster, and
// clusters can share a key, so recounting would be clusters × hosts.
func (ix *index) totals(cluster clusterKey) clusterTotals {
	if t, ok := ix.tot[cluster]; ok {
		return t
	}
	var t clusterTotals
	hostSet := map[string]bool{}
	for _, h := range ix.hostsByCl[cluster] {
		hostSet[h.Name] = true
		t.cores += h.CPUCores
		t.memBytes += h.MemoryBytes
		t.cpuUsed += h.CPUUsageMHz
		t.cpuCap += h.TotalCPUMHz()
		t.memUsedMB += h.MemUsageMB
	}
	for name := range hostSet {
		for _, vm := range ix.vmsByHost[name] {
			// Host names repeat across the vCenters of a combined scan.
			if vm.Template || vm.Origin != cluster.origin {
				continue
			}
			t.vms++
			if vm.PoweredOn() {
				t.vcpu += vm.VCPU
				t.vramMB += vm.MemoryMB
			}
		}
	}
	for _, ds := range ix.dsByCl[cluster] {
		t.datastores = append(t.datastores, ds)
		t.dsCap += ds.CapacityBytes
		t.dsUsed += ds.CapacityBytes - ds.FreeBytes
		t.provisioned += ds.ProvisionedBytes()
	}
	ix.tot[cluster] = t
	return t
}

func (ix *index) clusterRows() []Row {
	var rows []Row
	for _, g := range ix.clusterGroups() {
		c, t, hosts := g.c, ix.totals(g.key), ix.hostsByCl[g.key]
		r := float64(t.vcpu) / float64(max(t.cores, 1))
		vcpuRatio := ratioCell(float64(t.vcpu), float64(t.cores))
		if r > cpuOvercommitWarn {
			vcpuRatio.Tone = ToneWarn
		}
		capacity := Section{Title: "Capacity", Fields: fields(
			"CPU", fmtMHz(t.cpuUsed)+" of "+fmtMHz(t.cpuCap)+" used",
			"Memory", fmtMB(t.memUsedMB)+" of "+fmtBytes(t.memBytes)+" used",
			"Storage", fmtBytes(t.dsUsed)+" of "+fmtBytes(t.dsCap)+" used",
			"vCPU : pCore (powered-on)", ratio(float64(t.vcpu), float64(t.cores)),
			"vRAM : pRAM (powered-on)", ratio(float64(t.vramMB*mib), float64(t.memBytes)),
		)}
		datastores := func() Section {
			ds := Section{Title: "Datastores", Columns: []string{"Datastore", "Capacity", "Free %"}, Empty: "None"}
			for _, d := range t.datastores {
				ds.Rows = append(ds.Rows, []Cell{txt(d.Name), bytesCell(d.CapacityBytes), freePctCell(d.FreeBytes, d.CapacityBytes, 10, 15)})
			}
			return ds
		}
		if c == nil { // standalone hosts: no HA, DRS or EVC to show
			detail := func() []Section { return []Section{capacity, hostListSection(hosts), datastores()} }
			rows = append(rows, row(detail,
				txt(g.name()), intCell(int64(len(hosts))), intCell(int64(t.vms)), txt(""), txt(""), txt(""), vcpuRatio))
			continue
		}
		ha := toned(onOff(c.HAEnabled), ToneOK)
		if !c.HAEnabled {
			ha.Tone = ToneMuted
		}
		drs := toned(drsLabel(c), ToneOK)
		if !c.DRSEnabled {
			drs.Tone = ToneMuted
		} else if c.DRSBehavior != "fullyAutomated" {
			drs.Tone = ToneWarn
		}
		// Built when opened: clusters can share a name, and each would
		// list every host and datastore of that name.
		detail := func() []Section {
			return []Section{
				{Title: "Configuration", Fields: fields(
					"HA", onOff(c.HAEnabled),
					"HA admission control", onOff(c.AdmissionCtrl),
					"DRS", drsLabel(c),
					"EVC mode", c.EVCMode,
					"Hosts (effective)", strconv.Itoa(c.Hosts)+" ("+strconv.Itoa(c.EffectiveHosts)+")",
					"Managed object ID", c.MoRef,
				)},
				capacity,
				hostListSection(hosts),
				datastores(),
			}
		}
		rows = append(rows, row(detail,
			txt(c.Name), intCell(int64(c.Hosts)), intCell(int64(t.vms)), ha, drs, txt(evc(c.EVCMode)), vcpuRatio))
	}
	return rows
}

func drsLabel(c *inventory.Cluster) string {
	if !c.DRSEnabled {
		return "Disabled"
	}
	switch c.DRSBehavior {
	case "fullyAutomated":
		return "Fully automated"
	case "partiallyAutomated":
		return "Partially automated"
	case "manual":
		return "Manual"
	}
	return "Enabled"
}

func evc(mode string) string {
	if mode == "" {
		return "Disabled"
	}
	return mode
}

func (ix *index) poolRows() []Row {
	var rows []Row
	for i := range ix.inv.ResourcePools {
		p := &ix.inv.ResourcePools[i]
		limit := txt(fmtLimitMHz(p.CPULimitMHz))
		if p.CPULimitMHz >= 0 {
			limit.Tone = ToneWarn
		}
		// Built when opened: pools can share a path, and each would list
		// every VM of that path.
		detail := func() []Section {
			return []Section{
				{Title: "CPU", Fields: fields("Shares", p.CPUShares, "Reservation", fmtMHz(p.CPUReservationMHz), "Expandable", yesNo(p.CPUExpandable), "Limit", fmtLimitMHz(p.CPULimitMHz))},
				{Title: "Memory", Fields: fields("Shares", p.MemShares, "Reservation", fmtMB(p.MemReservationMB), "Expandable", yesNo(p.MemExpandable), "Limit", fmtLimitMB(p.MemLimitMB))},
				vmListSection("Virtual machines", ix.vmsByPool[p.Path], "No VMs in this pool"),
			}
		}
		rows = append(rows, row(detail,
			txt(p.Path), txt(p.Cluster), txt(p.CPUShares), txt(p.MemShares), limit,
			mbCell(p.MemReservationMB), intCell(int64(p.VMs))))
	}
	return rows
}

// ---- Storage ----

func (ix *index) diskRows() []Row {
	var rows []Row
	for _, vm := range ix.liveVMs() {
		detail := func() []Section { return focus(ix.vmDetail(vm), "Virtual disks") }
		for _, d := range vm.Disks {
			mode := txt(diskMode(d))
			if strings.HasPrefix(d.Mode, "independent") {
				mode.Tone = ToneWarn
			}
			rows = append(rows, row(detail,
				txt(vm.Name), txt(d.Label), bytesCell(d.CapacityBytes), txt(yesNo(d.Thin)), txt(d.Datastore), txt(d.Controller), mode))
		}
	}
	return rows
}

func (ix *index) partitionRows() []Row {
	var rows []Row
	for _, vm := range ix.liveVMs() {
		detail := func() []Section { return focus(ix.vmDetail(vm), "Guest partitions") }
		for _, p := range vm.Partitions {
			rows = append(rows, row(detail,
				txt(vm.Name), txt(p.Path), bytesCell(p.CapacityBytes), bytesCell(p.FreeBytes), freePctCell(p.FreeBytes, p.CapacityBytes, 5, 10)))
		}
	}
	return rows
}

func (ix *index) datastoreRows() []Row {
	// VMs per datastore name, templates left out as in every other count;
	// counted once, as many datastores can share a name.
	vms := map[string]int{}
	for name, list := range ix.vmsByDS {
		for _, vm := range list {
			if !vm.Template {
				vms[name]++
			}
		}
	}
	var rows []Row
	for i := range ix.inv.Datastores {
		d := &ix.inv.Datastores[i]
		prov := bytesCell(d.ProvisionedBytes())
		if d.CapacityBytes > 0 && d.ProvisionedBytes() > d.CapacityBytes {
			prov.Tone = ToneWarn
		}
		rows = append(rows, row(func() []Section { return ix.datastoreDetail(d) },
			txt(d.Name), txt(d.Type), bytesCell(d.CapacityBytes), bytesCell(d.FreeBytes), freePctCell(d.FreeBytes, d.CapacityBytes, 10, 15),
			prov, intCell(int64(len(d.Hosts))), intCell(int64(vms[d.Name]))))
	}
	return rows
}

// datastoreDetail is built only when a row is opened: datastores can share
// a name, and each would list every VM and file of that name.
func (ix *index) datastoreDetail(d *inventory.Datastore) []Section {
	free, prov := fmtBytes(d.FreeBytes), fmtBytes(d.ProvisionedBytes())
	if d.CapacityBytes > 0 {
		free += " (" + pctText(freePct(d.FreeBytes, d.CapacityBytes)) + ")"
		prov += " (" + pctText(provisionedPct(d)) + " of capacity)"
	} else {
		free = "Unknown"
	}
	hosts := Section{Title: "Mounted on hosts", Columns: []string{"Host", "Cluster"}, Empty: "Not mounted"}
	for _, h := range d.Hosts {
		cl := ""
		if hh := ix.hosts[h]; hh != nil {
			cl = clusterName(hh.Cluster)
		}
		hosts.Rows = append(hosts.Rows, []Cell{txt(h), txt(cl)})
	}
	files := Section{Title: "Largest files", Columns: []string{"Path", "Type", "Size"}, Empty: "File scan not available"}
	dsFiles := slices.Clone(ix.filesByDS[d.Name])
	slices.SortFunc(dsFiles, func(a, b *inventory.DatastoreFile) int { return cmp.Compare(b.SizeBytes, a.SizeBytes) })
	for _, f := range dsFiles[:min(len(dsFiles), 10)] {
		files.Rows = append(files.Rows, []Cell{txt(f.Path), txt(f.Type), bytesCell(f.SizeBytes)})
	}
	return []Section{
		{Title: "General", Fields: fields(
			"Type", d.Type,
			"URL", d.URL,
			"Accessible", yesNo(d.Accessible),
			"Maintenance mode", d.MaintenanceMode,
			"Extents", joinOr(d.Extents),
			"Managed object ID", d.MoRef,
		)},
		{Title: "Space", Fields: fields(
			"Capacity", fmtBytes(d.CapacityBytes),
			"Used", fmtBytes(d.CapacityBytes-d.FreeBytes),
			"Free", free,
			"Promised to thin disks", fmtBytes(d.UncommittedBytes),
			"Provisioned", prov,
		)},
		hosts,
		vmListSection("Virtual machines", ix.vmsByDS[d.Name], "No VMs on this datastore"),
		files,
	}
}

func (ix *index) hbaRows() []Row {
	var rows []Row
	for i := range ix.inv.Hosts {
		h := &ix.inv.Hosts[i]
		detail := func() []Section { return focus(ix.hostDetail(h), "Storage adapters") }
		for _, a := range h.HBAs {
			status := toned(a.Status, ToneOK)
			if a.Status != "" && a.Status != "online" && a.Status != "unknown" {
				status.Tone = ToneWarn
			}
			rows = append(rows, row(detail, txt(h.Name), txt(a.Device), txt(a.Type), txt(a.Model), txt(a.Driver), txt(a.WWN), status))
		}
	}
	return rows
}

func (ix *index) multipathRows() []Row {
	var rows []Row
	for i := range ix.inv.Hosts {
		h := &ix.inv.Hosts[i]
		detail := func() []Section { return focus(ix.hostDetail(h), "Storage paths") }
		for _, m := range h.Multipaths {
			active := intCell(int64(m.Active))
			rows = append(rows, row(detail, txt(h.Name), txt(m.Datastore), txt(m.LUN), txt(m.Policy), intCell(int64(m.Paths)), active, pathStateCell(m)))
		}
	}
	return rows
}

func (ix *index) fileDetail(f inventory.DatastoreFile) []Section {
	orphan := f.Orphan
	if orphan == "" {
		orphan = "No — referenced by inventory"
	}
	return []Section{{Title: "File", Fields: fields(
		"Datastore", f.Datastore,
		"Path", f.Path,
		"Full path", "["+f.Datastore+"] "+f.Path,
		"Type", f.Type,
		"Size", fmtBytes(f.SizeBytes),
		"Modified", fmtTime(f.Modified),
		"Orphaned", orphan,
	)}}
}

func (ix *index) fileRows() []Row {
	var rows []Row
	for _, f := range ix.inv.Files {
		t := txt(f.Type)
		if f.Type == "Snapshot delta" {
			t.Tone = ToneWarn
		}
		rows = append(rows, row(func() []Section { return ix.fileDetail(f) }, txt(f.Datastore), txt(f.Path), t, bytesCell(f.SizeBytes), dateCell(f.Modified)))
	}
	return rows
}

// ---- Network ----

func (ix *index) nicRows() []Row {
	var rows []Row
	for _, vm := range ix.liveVMs() {
		detail := func() []Section { return focus(ix.vmDetail(vm), "Network adapters") }
		for _, n := range vm.NICs {
			typ := txt(n.Type)
			if strings.HasPrefix(n.Type, "E1000") {
				typ.Tone = ToneWarn
			}
			rows = append(rows, row(detail, txt(vm.Name), txt(n.Label), typ, txt(n.Network), txt(n.MAC), connectedCell(n.Connected), txt(firstIPv4(n.IPs))))
		}
	}
	return rows
}

func firstIPv4(ips []string) string {
	for _, ip := range ips {
		if strings.Count(ip, ".") == 3 {
			return ip
		}
	}
	return ""
}

func acceptCell(accept bool) Cell {
	if accept {
		return toned("Accept", ToneWarn)
	}
	return toned("Reject", ToneOK)
}

func (ix *index) vswitchRows() []Row {
	var rows []Row
	for i := range ix.inv.Hosts {
		h := &ix.inv.Hosts[i]
		for _, s := range h.VSwitches {
			// Built when opened: scanning the host's port groups for every
			// switch up front is switches × port groups.
			detail := func() []Section {
				pgs := Section{Title: "Port groups", Columns: []string{"Port group", "VLAN", "Active uplinks"}, Empty: "No port groups"}
				for _, pg := range h.PortGroups {
					if pg.Switch == s.Name {
						pgs.Rows = append(pgs.Rows, []Cell{txt(pg.Name), intCell(int64(pg.VLAN)), txt(joinOr(pg.ActiveUplinks))})
					}
				}
				return []Section{
					{Title: "Switch", Fields: fields(
						"Host", h.Name, "Ports", strconv.Itoa(s.Ports), "MTU", strconv.Itoa(s.MTU), "Uplinks", joinOr(s.Uplinks),
						"Promiscuous mode", acceptCell(s.Promiscuous).Text, "MAC address changes", acceptCell(s.MACChanges).Text,
						"Forged transmits", acceptCell(s.ForgedTransmits).Text,
					)},
					pgs,
				}
			}
			rows = append(rows, row(detail, txt(h.Name), txt(s.Name), intCell(int64(s.Ports)), intCell(int64(s.MTU)), txt(joinOr(s.Uplinks)),
				acceptCell(s.Promiscuous), acceptCell(s.MACChanges), acceptCell(s.ForgedTransmits)))
		}
	}
	return rows
}

func (ix *index) portGroupRows() []Row {
	// VLAN per port-group name across hosts, to flag mismatches.
	vlans := map[string]map[int]bool{}
	for _, h := range ix.inv.Hosts {
		for _, pg := range h.PortGroups {
			if vlans[pg.Name] == nil {
				vlans[pg.Name] = map[int]bool{}
			}
			vlans[pg.Name][pg.VLAN] = true
		}
	}
	var rows []Row
	for i := range ix.inv.Hosts {
		h := &ix.inv.Hosts[i]
		for _, pg := range h.PortGroups {
			vlan := intCell(int64(pg.VLAN))
			if len(vlans[pg.Name]) > 1 {
				vlan.Tone = ToneWarn
				vlan.Text += " (differs across hosts)"
			}
			// Built when opened: every host has its own port group of the
			// same name, and each would list every VM on that network.
			detail := func() []Section {
				return []Section{
					{Title: "Port group", Fields: fields("Host", h.Name, "Switch", pg.Switch, "VLAN", strconv.Itoa(pg.VLAN), "Active uplinks", joinOr(pg.ActiveUplinks))},
					vmListSection("Connected VMs", ix.vmsByNet[pg.Name], "No VMs on this network"),
				}
			}
			rows = append(rows, row(detail, txt(h.Name), txt(pg.Name), txt(pg.Switch), vlan, txt(joinOr(pg.ActiveUplinks))))
		}
	}
	return rows
}

func (ix *index) dvSwitchRows() []Row {
	var rows []Row
	for _, s := range ix.inv.DVSwitches {
		nioc := toned(onOff(s.NIOC), ToneOK)
		if !s.NIOC {
			nioc.Tone = ToneMuted
		}
		// Built when opened: switches can share a name, and each would
		// list every port group of that name.
		detail := func() []Section {
			pgs := Section{Title: "Port groups", Columns: []string{"Port group", "VLAN", "Ports"}, Empty: "No port groups"}
			for _, pg := range ix.pgsBySw[s.Name] {
				pgs.Rows = append(pgs.Rows, []Cell{txt(pg.Name), txt(pg.VLAN), intCell(int64(pg.Ports))})
			}
			return []Section{
				{Title: "Switch", Fields: fields("Vendor", s.Vendor, "Version", s.Version, "Member hosts", strconv.Itoa(s.Hosts),
					"Max MTU", strconv.Itoa(s.MTU), "Uplinks per host", strconv.Itoa(s.Uplinks), "Ports", strconv.Itoa(s.Ports), "Network I/O Control", onOff(s.NIOC))},
				pgs,
			}
		}
		rows = append(rows, row(detail, txt(s.Name), txt(s.Version), intCell(int64(s.Hosts)), intCell(int64(s.MTU)), intCell(int64(s.Uplinks)), nioc, intCell(int64(s.PortGroups))))
	}
	return rows
}

func (ix *index) dvPortRows() []Row {
	var rows []Row
	for _, pg := range ix.inv.DVPortGroups {
		// Built when opened: port groups can share a name, and each would
		// list every VM on that network.
		detail := func() []Section {
			return []Section{
				{Title: "Port group", Fields: fields("Switch", pg.Switch, "VLAN", pg.VLAN, "Ports", strconv.Itoa(pg.Ports), "Port binding", pg.Binding, "Teaming", pg.Teaming)},
				vmListSection("Connected VMs", ix.vmsByNet[pg.Name], "No VMs on this port group"),
			}
		}
		rows = append(rows, row(detail, txt(pg.Name), txt(pg.Switch), txt(pg.VLAN), intCell(int64(pg.Ports)), txt(pg.Binding), txt(pg.Teaming)))
	}
	return rows
}

func (ix *index) vmkRows() []Row {
	var rows []Row
	for i := range ix.inv.Hosts {
		h := &ix.inv.Hosts[i]
		for _, k := range h.VMKernels {
			detail := []Section{
				{Title: "VMkernel adapter", Fields: fields("Host", h.Name, "Device", k.Device, "Port group", k.PortGroup, "IP address", k.IP,
					"Netmask", k.Netmask, "MAC", k.MAC, "MTU", strconv.Itoa(k.MTU), "Services", joinOr(k.Services))},
			}
			rows = append(rows, row(func() []Section { return append(detail, focus(ix.hostDetail(h), "VMkernel adapters")...) },
				txt(h.Name), txt(k.Device), txt(k.PortGroup), txt(k.IP), txt(joinOr(k.Services)), intCell(int64(k.MTU))))
		}
	}
	return rows
}

func (ix *index) hostNICRows() []Row {
	var rows []Row
	for i := range ix.inv.Hosts {
		h := &ix.inv.Hosts[i]
		detail := func() []Section { return focus(ix.hostDetail(h), "Physical NICs") }
		for _, n := range h.NICs {
			duplex := "Full"
			if !n.Duplex {
				duplex = "Half"
			}
			if n.SpeedMbps == 0 {
				duplex = ""
			}
			rows = append(rows, row(detail, txt(h.Name), txt(n.Device), txt(n.Driver), nicSpeedCell(n), txt(duplex), txt(n.Switch), txt(n.MAC)))
		}
	}
	return rows
}

// ---- Health & hygiene ----

func (ix *index) snapshotRows() []Row {
	var rows []Row
	for _, vm := range ix.liveVMs() {
		detail := func() []Section { return focus(ix.vmDetail(vm), "Snapshots") }
		for _, sn := range vm.Snapshots {
			snap := Section{Title: "Snapshot", Fields: fields(
				"Name", sn.Name, "Description", sn.Description, "Created", fmtTime(sn.Created), "Parent", sn.Parent,
				"Size", fmtBytes(sn.SizeBytes), "Quiesced", yesNo(sn.Quiesced), "Memory included", yesNo(snapshotMemory(sn)),
				"Current (you are here)", yesNo(sn.Current),
			)}
			rows = append(rows, row(func() []Section { return append([]Section{snap}, detail()...) },
				txt(vm.Name), txt(sn.Name), dateCell(sn.Created), ix.snapAgeCell(sn), bytesCell(sn.SizeBytes), txt(yesNo(sn.Quiesced))))
		}
	}
	return rows
}

// snapshotMemory is whether a snapshot saved the VM's memory. Scans that
// don't record it fall back to the power state: memory can only be saved
// from a running VM, though a running VM's snapshot may leave it out.
func snapshotMemory(sn inventory.Snapshot) bool {
	if sn.Memory != nil {
		return *sn.Memory
	}
	return sn.PowerState == "poweredOn"
}

func (ix *index) toolsRows() []Row {
	var rows []Row
	for _, vm := range ix.liveVMs() {
		status, tone := toolsState(vm)
		guest := vm.GuestOS
		if guest == "" {
			guest = vm.ConfiguredOS
		}
		rows = append(rows, row(func() []Section { return focus(ix.vmDetail(vm), "VMware Tools") },
			txt(vm.Name), toned(status, tone), txt(vm.Tools.Version), txt(vm.Tools.UpgradePolicy), txt(guest)))
	}
	return rows
}

func (ix *index) orphanRows() []Row {
	var rows []Row
	for _, f := range ix.inv.Files {
		if f.Orphan == "" {
			continue
		}
		rows = append(rows, row(func() []Section { return ix.fileDetail(f) }, txt(f.Datastore), txt(f.Path), bytesCell(f.SizeBytes), dateCell(f.Modified), txt(f.Orphan)))
	}
	return rows
}

func (ix *index) mediaRows() []Row {
	var rows []Row
	for _, vm := range ix.liveVMs() {
		detail := func() []Section { return focus(ix.vmDetail(vm), "CD/DVD & USB") }
		for _, m := range vm.Media {
			rows = append(rows, row(detail, txt(vm.Name), txt(m.Label), txt(m.Type), txt(m.Backing), mediaConnectedCell(m.Connected)))
		}
	}
	return rows
}

// maxHWVersion maps an ESXi version to the newest virtual hardware it runs.
func maxHWVersion(esxi string) int {
	parts := strings.SplitN(esxi, ".", 3)
	if len(parts) < 2 {
		return 0
	}
	major, _ := strconv.Atoi(parts[0])
	minor, _ := strconv.Atoi(parts[1])
	update := 0
	if len(parts) == 3 {
		update, _ = strconv.Atoi(parts[2])
	}
	switch {
	case major >= 9:
		return 22
	case major == 8 && update >= 2:
		return 21
	case major == 8:
		return 20
	case major == 7 && update >= 2:
		return 19
	case major == 7 && update == 1:
		return 18
	case major == 7:
		return 17
	case major == 6 && minor >= 7:
		return 15
	case major == 6 && minor == 5:
		return 13
	}
	return 0
}

func hwNumber(v string) int {
	n, _ := strconv.Atoi(strings.TrimPrefix(v, "vmx-"))
	return n
}

func (ix *index) hwRows() []Row {
	var rows []Row
	for _, vm := range ix.liveVMs() {
		hostMax := 0
		if h := ix.hosts[vm.Host]; h != nil {
			hostMax = maxHWVersion(h.Version)
		}
		cur := hwNumber(vm.HWVersion)
		var upgrade Cell
		switch {
		case hostMax == 0 || cur == 0:
			upgrade = toned("Unknown", ToneMuted)
		case cur >= hostMax:
			upgrade = toned("Current", ToneOK)
		case hostMax-cur >= hwBehindWarn:
			upgrade = toned(plural(hostMax-cur, "version behind", "versions behind"), ToneWarn)
		default:
			upgrade = toned("Available", ToneMuted)
		}
		maxText := ""
		if hostMax > 0 {
			maxText = "vmx-" + strconv.Itoa(hostMax)
		}
		rows = append(rows, row(func() []Section { return focus(ix.vmDetail(vm), "Configuration") },
			txt(vm.Name), num(vm.HWVersion, float64(cur)), txt(maxText), txt(vm.Cluster), upgrade))
	}
	return rows
}

func (ix *index) overcommitRows() []Row {
	var rows []Row
	for _, g := range ix.clusterGroups() {
		t := ix.totals(g.key)
		cpuR := float64(t.vcpu) / float64(max(t.cores, 1))
		memR := float64(t.vramMB*mib) / float64(max(t.memBytes, 1))
		stoR := float64(t.provisioned) / float64(max(t.dsCap, 1))
		cpu := ratioCell(float64(t.vcpu), float64(t.cores))
		mem := ratioCell(float64(t.vramMB*mib), float64(t.memBytes))
		sto := ratioCell(float64(t.provisioned), float64(t.dsCap))
		status := toned("Healthy", ToneOK)
		if cpuR > cpuOvercommitWarn {
			cpu.Tone, status = ToneWarn, toned("Review", ToneWarn)
		}
		if memR > memOvercommitWarn {
			mem.Tone, status = ToneWarn, toned("Review", ToneWarn)
		}
		if stoR > 1 {
			sto.Tone, status = ToneWarn, toned("Review", ToneWarn)
		}
		// Built when opened: clusters can share a name, and each would
		// list every host of that name.
		detail := func() []Section {
			return []Section{
				{Title: "How this is calculated", Fields: fields(
					"Powered-on vCPU", strconv.Itoa(t.vcpu),
					"Physical cores", strconv.Itoa(t.cores),
					"Powered-on vRAM", fmtMB(t.vramMB),
					"Physical memory", fmtBytes(t.memBytes),
					"Provisioned storage", fmtBytes(t.provisioned),
					"Datastore capacity", fmtBytes(t.dsCap),
					"Warning thresholds", "vCPU > 4 : 1, vRAM > 1.5 : 1, storage > 1 : 1",
				)},
				hostListSection(ix.hostsByCl[g.key]),
			}
		}
		rows = append(rows, row(detail, txt(g.name()), cpu, mem, sto, status))
	}
	return rows
}

func (ix *index) poweredOffRows() []Row {
	var rows []Row
	for _, vm := range ix.liveVMs() {
		// Everything not running, as the Overview counts it "off".
		if vm.PoweredOn() {
			continue
		}
		changed := dateCell(vm.ConfigChanged)
		if d := days(ix.now, vm.ConfigChanged); d > hostUptimeDays && !vm.ConfigChanged.IsZero() {
			changed.Tone = ToneWarn
		}
		rows = append(rows, row(func() []Section { return ix.vmDetail(vm) }, txt(vm.Name), powerCell(vm.PowerState, vm.Template), changed,
			bytesCell(vm.UsedBytes), bytesCell(vm.ProvisionedBytes), txt(vm.Datastore), txt(vm.Annotation)))
	}
	return rows
}

// ---- Compliance ----

func (ix *index) licenseRows() []Row {
	var rows []Row
	for _, l := range ix.inv.Licenses {
		total := "Unlimited"
		if l.Total > 0 {
			total = strconv.Itoa(l.Total) + " " + l.CostUnit
		}
		used := measure(strconv.Itoa(l.Used)+" "+l.CostUnit, float64(l.Used), UnitCount)
		if l.Total > 0 && l.Used > l.Total {
			used.Tone = ToneCrit
		}
		expires := toned("Never", ToneNone)
		if !l.Expires.IsZero() {
			expires = dateCell(l.Expires)
			if tone := licenseExpiryTone(ix.now, l.Expires); tone != ToneNone {
				expires.Tone = tone
			}
		}
		detail := []Section{{Title: "License", Fields: fields(
			"Product", l.Name, "Edition", l.EditionKey, "Key (masked)", l.MaskedKey, "Used", strconv.Itoa(l.Used),
			"Total", total, "Cost unit", l.CostUnit, "Expires", expires.Text,
		)}}
		rows = append(rows, row(fixed(detail), txt(l.Name), txt(l.MaskedKey), used, txt(total), expires))
	}
	return rows
}

// licenseExpiryTone is ToneCrit once a license has expired and ToneWarn
// within licenseExpiryDays of it. The findings and the Licenses view both
// use it, so they agree to the hour.
func licenseExpiryTone(now, expires time.Time) Tone {
	switch left := expires.Sub(now); {
	case expires.IsZero():
	case left <= 0:
		return ToneCrit
	case left < licenseExpiryDays*24*time.Hour:
		return ToneWarn
	}
	return ToneNone
}

func esxiMajor(v string) int {
	n, _ := strconv.Atoi(strings.SplitN(v, ".", 2)[0])
	return n
}

func (ix *index) buildRows() []Row {
	var rows []Row
	for i := range ix.inv.Hosts {
		h := &ix.inv.Hosts[i]
		status := toned("Supported", ToneOK)
		if m := esxiMajor(h.Version); m > 0 && m < minSupportedESXiMajor {
			status = toned("Out of support", ToneCrit)
		}
		rows = append(rows, row(func() []Section { return ix.hostDetail(h) }, txt(h.Name), txt(h.Version), txt(h.Build), txt(clusterName(h.Cluster)), status))
	}
	return rows
}

func (ix *index) sourceRows() []Row {
	s := ix.inv.Source
	pairs := [][2]string{
		{"Server", s.Server},
		{"Source", string(s.Kind)},
		{"Product", s.FullName},
		{"Version", s.Version},
		{"Build", s.Build},
		{"API type", s.APIType},
		{"API version", s.APIVersion},
		{"Instance UUID", s.InstanceID},
		{"Scanned by", s.Username},
		{"Collected", fmtTime(s.CollectedAt)},
		{"Collection time", s.Duration.Round(1e8).String()},
		{"VMs / hosts / datastores", strconv.Itoa(len(ix.liveVMs())) + " / " + strconv.Itoa(len(ix.inv.Hosts)) + " / " + strconv.Itoa(len(ix.inv.Datastores))},
	}
	rows := make([]Row, 0, len(pairs))
	for _, p := range pairs {
		rows = append(rows, row(fixed([]Section{{Title: p[0], Fields: fields(p[0], p[1])}}), txt(p[0]), txt(p[1])))
	}
	return rows
}
