// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package demo builds a fictional but realistic inventory, so BurrowScope
// can be explored and tested without a vCenter. It is deterministic: the same
// clock gives the same inventory.
package demo

import (
	"fmt"
	"time"

	"github.com/burrowscope/burrowscope/inventory"
)

const (
	gib = int64(1) << 30
	tib = int64(1) << 40
)

type clusterDef struct {
	name, evc, ds, dvs string
	hosts              []string
	versions           []string // per host
	model, cpu         string
	cores              int
	memGiB             int64
	nicMbps            int
}

var clusterDefs = []clusterDef{
	{"Prod-A", "intel-sapphirerapids", "ds-prod-ssd-01", "DSwitch-Prod",
		[]string{"esx01", "esx02", "esx03", "esx04", "esx05", "esx06"},
		[]string{"8.0.3", "8.0.3", "8.0.3", "8.0.3", "8.0.3", "8.0.3"},
		"PowerEdge R760", "Intel(R) Xeon(R) Gold 6430", 64, 1024, 25000},
	{"Prod-B", "intel-icelake", "ds-prod-ssd-02", "DSwitch-Prod",
		[]string{"esx07", "esx08", "esx09", "esx10", "esx11", "esx12"},
		[]string{"8.0.1", "8.0.3", "8.0.3", "8.0.3", "8.0.3", "8.0.3"},
		"ProLiant DL380 Gen11", "Intel(R) Xeon(R) Gold 6438N", 64, 768, 25000},
	{"Dev", "", "ds-dev-01", "DSwitch-Dev",
		[]string{"esx13", "esx14", "esx15", "esx16", "esx17", "esx18"},
		[]string{"8.0.2", "7.0.3", "7.0.3", "8.0.2", "8.0.2", "8.0.2"},
		"PowerEdge R650", "Intel(R) Xeon(R) Silver 4314", 32, 512, 10000},
}

var builds = map[string]string{"8.0.3": "24022510", "8.0.2": "22380479", "8.0.1": "21495797", "7.0.3": "20036589"}

type vmDef struct {
	name, cluster, os, guestID string
	vcpu                       int
	memGiB                     int64
	disksGiB                   []int64
	net                        string
	on                         bool
}

func vmDefs() []vmDef {
	var defs []vmDef
	add := func(prefix, cluster, os, guestID string, n, vcpu int, mem int64, disks []int64, net string) {
		for i := 1; i <= n; i++ {
			defs = append(defs, vmDef{fmt.Sprintf("%s-%02d", prefix, i), cluster, os, guestID, vcpu, mem, disks, net, true})
		}
	}
	ubuntu, rhel, win22, win19 := "Ubuntu Linux (64-bit)", "Red Hat Enterprise Linux 9 (64-bit)", "Microsoft Windows Server 2022 (64-bit)", "Microsoft Windows Server 2019 (64-bit)"
	add("web-prod", "Prod-A", ubuntu, "ubuntu64Guest", 8, 4, 16, []int64{120}, "PG-Web-110")
	add("sql-prod", "Prod-A", win22, "windows2019srvNext_64Guest", 3, 16, 128, []int64{100, 2048}, "PG-DB-120")
	add("app-api", "Prod-A", rhel, "rhel9_64Guest", 6, 8, 32, []int64{80, 200}, "PG-App-130")
	add("cache", "Prod-A", rhel, "rhel9_64Guest", 3, 4, 64, []int64{60}, "PG-App-130")
	add("app-erp", "Prod-B", rhel, "rhel9_64Guest", 2, 8, 64, []int64{100, 500}, "PG-App-130")
	add("file", "Prod-B", win19, "windows2019srv_64Guest", 2, 2, 8, []int64{80, 4096}, "PG-Web-110")
	add("dc", "Prod-B", win22, "windows2019srvNext_64Guest", 2, 2, 8, []int64{80}, "PG-Infra-100")
	add("backup-proxy", "Prod-B", win22, "windows2019srvNext_64Guest", 2, 8, 16, []int64{100}, "PG-Backup-200")
	add("mail", "Prod-B", win22, "windows2019srvNext_64Guest", 1, 8, 48, []int64{100, 800}, "PG-App-130")
	add("build-agent", "Dev", ubuntu, "ubuntu64Guest", 8, 4, 8, []int64{80}, "VM Network")
	add("test-vm", "Dev", ubuntu, "ubuntu64Guest", 5, 2, 4, []int64{40}, "VM Network")
	add("gitlab", "Dev", ubuntu, "ubuntu64Guest", 1, 8, 32, []int64{100, 500}, "VM Network")
	defs = append(defs,
		vmDef{"old-crm-01", "Dev", "Microsoft Windows Server 2012 R2 (64-bit)", "windows8Server64Guest", 2, 4, []int64{60}, "VM Network", false},
		vmDef{"vdi-gold", "Dev", "Microsoft Windows 11 (64-bit)", "windows11_64Guest", 2, 8, []int64{60}, "VM Network", false},
	)
	return defs
}

// Inventory returns the demo inventory as of now.
func Inventory(now time.Time) *inventory.Inventory {
	now = now.UTC().Truncate(time.Second)
	ago := func(d int) time.Time { return now.Add(-time.Duration(d) * 24 * time.Hour) }

	inv := &inventory.Inventory{
		SchemaVersion: inventory.SchemaVersion,
		Source: inventory.Source{
			Kind: inventory.SourceDemo, Server: "vcsa01.demo.local", Username: "demo",
			FullName: "VMware vCenter Server 8.0.3 build-24022515", Version: "8.0.3", Build: "24022515",
			APIVersion: "8.0.3.0", APIType: "VirtualCenter", InstanceID: "8f6c2b1e-3a5d-4c7b-9e21-6d0f4a8b2c13",
			CollectedAt: now, Duration: 38 * time.Second,
		},
	}

	for _, c := range clusterDefs {
		drs := "fullyAutomated"
		if c.name == "Prod-B" {
			drs = "manual"
		}
		inv.Clusters = append(inv.Clusters, inventory.Cluster{
			Name: c.name, MoRef: "domain-c" + c.name, HAEnabled: c.name != "Dev", AdmissionCtrl: c.name != "Dev",
			DRSEnabled: true, DRSBehavior: drs,
			EVCMode: c.evc, Hosts: len(c.hosts), EffectiveHosts: len(c.hosts),
			TotalCPUMHz: int64(len(c.hosts)*c.cores) * 2100, TotalMemBytes: int64(len(c.hosts)) * c.memGiB * gib, CPUCores: len(c.hosts) * c.cores,
		})
		for i, h := range c.hosts {
			inv.Hosts = append(inv.Hosts, demoHost(c, i, h, now))
		}
	}

	pools := map[string]string{"Prod-A": "Prod-A/Production-Normal", "Prod-B": "Prod-B/Production-Normal", "Dev": "Dev/Dev-Sandbox"}
	for i, def := range vmDefs() {
		c := clusterDefsByName(def.cluster)
		inv.VMs = append(inv.VMs, demoVM(def, i, c.hosts[i%len(c.hosts)], c, pools[def.cluster], now))
	}
	inv.VMs = append(inv.VMs, inventory.VM{
		Name: "tpl-ubuntu-24.04", MoRef: "vm-9001", Template: true, PowerState: "poweredOff", Cluster: "Dev", Host: "esx13.demo.local",
		Folder: "Templates", Datastore: "ds-dev-01", VMXPath: "[ds-dev-01] tpl-ubuntu-24.04/tpl-ubuntu-24.04.vmtx",
		ConfiguredOS: "Ubuntu Linux (64-bit)", HWVersion: "vmx-21", VCPU: 2, CoresPerSocket: 2, MemoryMB: 4096,
		CPULimitMHz: -1, MemLimitMB: -1, ProvisionedBytes: 40 * gib, UsedBytes: 9 * gib,
		Disks: []inventory.Disk{{Label: "Hard disk 1", CapacityBytes: 40 * gib, Thin: true, Datastore: "ds-dev-01", FileName: "[ds-dev-01] tpl-ubuntu-24.04/tpl-ubuntu-24.04.vmdk", Controller: "SCSI 0:0", ControllerType: "PVSCSI", Mode: "persistent"}},
	})
	applyStories(inv, ago)

	inv.ResourcePools = demoPools(inv)
	inv.Datastores = demoDatastores(inv)
	inv.DVSwitches, inv.DVPortGroups = demoDVS()
	inv.Licenses = []inventory.License{
		{Name: "vSphere 8 Enterprise Plus", MaskedKey: inventory.MaskLicenseKey("DEMO0-00000-00000-00000-4K2M1"), EditionKey: "esx.enterprisePlus.cpuPackageCoreLimited", Used: 36, Total: 48, CostUnit: "CPUs"},
		{Name: "vCenter Server 8 Standard", MaskedKey: inventory.MaskLicenseKey("DEMO0-00000-00000-00000-9QW3T"), EditionKey: "vc.standard.instance", Used: 1, Total: 1, CostUnit: "instances"},
		{Name: "vSAN 8 Enterprise", MaskedKey: inventory.MaskLicenseKey("DEMO0-00000-00000-00000-LL7P0"), EditionKey: "vsan.enterprise", Used: 12, Total: 12, CostUnit: "CPUs", Expires: now.AddDate(0, 0, 60)},
	}
	inv.Files = demoFiles(inv, now)
	return inv
}

func clusterDefsByName(name string) clusterDef {
	for _, c := range clusterDefs {
		if c.name == name {
			return c
		}
	}
	return clusterDefs[0]
}

func demoHost(c clusterDef, i int, name string, now time.Time) inventory.Host {
	ver := c.versions[i]
	uptime := 34 + (i*37)%180
	if name == "esx07" {
		uptime = 418
	}
	h := inventory.Host{
		Name: name + ".demo.local", MoRef: "host-" + name, Cluster: c.name,
		Vendor: map[bool]string{true: "HPE", false: "Dell Inc."}[c.name == "Prod-B"], Model: c.model,
		Serial: fmt.Sprintf("SN%06d", 100000+i*7919+len(c.name)*31), BIOSVersion: "2.3.5", BIOSDate: now.AddDate(-1, -2, 0),
		CPUModel: c.cpu, CPUSockets: 2, CPUCores: c.cores, CPUThreads: c.cores * 2, CPUMHz: 2100,
		MemoryBytes: c.memGiB * gib, Version: ver, Build: builds[ver], FullName: "VMware ESXi " + ver + " build-" + builds[ver],
		ConnectionState: "connected", PowerState: "poweredOn", BootTime: now.AddDate(0, 0, -uptime),
		NTPServers: []string{"ntp1.demo.local", "ntp2.demo.local"}, DNSServers: []string{"10.0.0.10", "10.0.0.11"},
	}
	load := map[string][2]float64{"Prod-A": {0.68, 0.74}, "Prod-B": {0.52, 0.61}, "Dev": {0.39, 0.70}}[c.name]
	jitter := float64(i%3-1) * 0.05
	h.CPUUsageMHz = int64(float64(h.TotalCPUMHz()) * (load[0] + jitter))
	h.MemUsageMB = int64(float64(c.memGiB*1024) * (load[1] - jitter))
	if name == "esx18" {
		h.InMaintenance = true
	}

	octet := 10 + i
	switch c.name {
	case "Prod-B":
		octet = 20 + i
	case "Dev":
		octet = 30 + i
	}
	uplinkSwitch := c.dvs
	if c.name == "Dev" {
		uplinkSwitch = "vSwitch0"
	}
	for n := range 4 {
		speed := c.nicMbps
		if name == "esx07" && n == 1 {
			speed = 1000
		}
		sw := uplinkSwitch
		if c.name == "Dev" && n >= 2 {
			sw = "vSwitch1"
		}
		driver := map[string]string{"Prod-A": "bnxtnet", "Prod-B": "icen", "Dev": "ixgben"}[c.name]
		if name == "esx07" && n == 1 {
			driver = "ntg3"
		}
		h.NICs = append(h.NICs, inventory.HostNIC{Device: fmt.Sprintf("vmnic%d", n), Driver: driver, MAC: fmt.Sprintf("b4:96:91:%02x:%02x:%02x", octet, i, n), SpeedMbps: speed, Duplex: true, Switch: sw})
	}
	mtu := 9000
	if name == "esx07" {
		mtu = 1500
	}
	h.VMKernels = []inventory.VMKernel{
		{Device: "vmk0", PortGroup: "Management", IP: fmt.Sprintf("10.0.0.%d", octet), Netmask: "255.255.255.0", MAC: fmt.Sprintf("00:50:56:6a:%02x:00", octet), MTU: 1500, Services: []string{"Management"}},
		{Device: "vmk1", PortGroup: "vMotion", IP: fmt.Sprintf("10.0.50.%d", octet), Netmask: "255.255.255.0", MAC: fmt.Sprintf("00:50:56:6a:%02x:01", octet), MTU: mtu, Services: []string{"vMotion"}},
		{Device: "vmk2", PortGroup: "Storage", IP: fmt.Sprintf("10.0.30.%d", octet), Netmask: "255.255.255.0", MAC: fmt.Sprintf("00:50:56:6a:%02x:02", octet), MTU: 9000},
	}
	if c.name == "Dev" {
		h.VMKernels[2].Services = []string{"vSAN"}
		h.HBAs = []inventory.HBA{
			{Device: "vmhba0", Type: "SAS", Model: "PERC H755", Driver: "lsi_mr3", Status: "online"},
			{Device: "vmhba64", Type: "iSCSI", Model: "iSCSI Software Adapter", Driver: "iscsi_vmk", Status: "online", WWN: "iqn.1998-01.com.vmware:" + name},
		}
		promisc := name == "esx15"
		h.VSwitches = []inventory.VSwitch{
			{Name: "vSwitch0", Ports: 128, MTU: 1500, Uplinks: []string{"vmnic0", "vmnic1"}, Promiscuous: promisc, MACChanges: true, ForgedTransmits: true},
			{Name: "vSwitch1", Ports: 64, MTU: 9000, Uplinks: []string{"vmnic2", "vmnic3"}},
		}
		vlan := 10
		if name == "esx15" {
			vlan = 11
		}
		h.PortGroups = []inventory.PortGroup{
			{Name: "Management Network", Switch: "vSwitch0", VLAN: 0, ActiveUplinks: []string{"vmnic0"}},
			{Name: "VM Network", Switch: "vSwitch0", VLAN: vlan, ActiveUplinks: []string{"vmnic0", "vmnic1"}},
			{Name: "Storage", Switch: "vSwitch1", VLAN: 300, ActiveUplinks: []string{"vmnic2", "vmnic3"}},
		}
	} else {
		for n := range 2 {
			h.HBAs = append(h.HBAs, inventory.HBA{Device: fmt.Sprintf("vmhba%d", 64+n), Type: "Fibre Channel", Model: "QLE2772", Driver: "qlnativefc", Status: "online",
				WWN: fmt.Sprintf("21:00:00:24:ff:%02x:%02x:%02x", octet, i, n)})
		}
		for _, ds := range []string{"ds-prod-ssd-01", "ds-prod-ssd-02"} {
			mp := inventory.Multipath{Datastore: ds, LUN: "naa.600a0980383136" + fmt.Sprintf("%x", len(ds)) + ds[len(ds)-2:], Policy: "VMW_PSP_RR", Paths: 4, Active: 4}
			if name == "esx07" {
				mp.Policy, mp.Active = "VMW_PSP_MRU", 1
			}
			if name == "esx08" && ds == "ds-prod-ssd-02" {
				mp.Active, mp.Dead = 2, 2
			}
			h.Multipaths = append(h.Multipaths, mp)
		}
	}
	return h
}

func demoVM(def vmDef, i int, host string, c clusterDef, pool string, now time.Time) inventory.VM {
	ds := c.ds
	if def.cluster == "Prod-B" && len(def.disksGiB) > 1 && def.disksGiB[1] >= 800 {
		ds = "ds-prod-nl-01"
	}
	windows := def.guestID[:3] == "win"
	vm := inventory.VM{
		Name: def.name, MoRef: fmt.Sprintf("vm-%d", 1001+i), UUID: fmt.Sprintf("4211%04x-7c1e-4b2a-9f3d-%012x", i, 0xa1b2c3d40000+i),
		InstanceUUID: fmt.Sprintf("5011%04x-2b3c-4d5e-8f60-%012x", i, 0xf1e2d3c40000+i),
		PowerState:   map[bool]string{true: "poweredOn", false: "poweredOff"}[def.on], Connection: "connected",
		Cluster: def.cluster, Host: host + ".demo.local", Folder: "Datacenter/vm/" + def.cluster, ResourcePool: pool,
		Datastore: ds, VMXPath: fmt.Sprintf("[%s] %s/%s.vmx", ds, def.name, def.name),
		GuestID: def.guestID, ConfiguredOS: def.os, Firmware: "efi", HWVersion: "vmx-20", CBTEnabled: def.cluster != "Dev",
		ConfigChanged: now.AddDate(0, 0, -(20 + i*11%300)),
		VCPU:          def.vcpu, CoresPerSocket: def.vcpu, CPULimitMHz: -1, CPUShares: "normal", CPUHotAdd: def.vcpu <= 4,
		MemoryMB: def.memGiB * 1024, MemLimitMB: -1, MemShares: "normal",
		Tools: inventory.Tools{Status: "toolsOk", VersionStatus: "guestToolsCurrent", RunningStatus: "guestToolsRunning", Version: "12352", UpgradePolicy: "manual"},
	}
	if !windows {
		vm.Tools.VersionStatus, vm.Tools.Version = "guestToolsUnmanaged", "12389"
	}
	if def.cluster == "Prod-A" {
		vm.HWVersion = "vmx-21"
	}
	if def.on {
		vm.BootTime = now.AddDate(0, 0, -(3 + i*7%90))
		vm.GuestOS = def.os
		vm.GuestHostname = def.name + ".demo.local"
		vm.CPUUsageMHz = int64(def.vcpu) * int64(200+i*37%900)
		vm.ActiveMemMB = def.memGiB * 1024 * int64(15+i*13%60) / 100
	} else {
		vm.Tools.Status, vm.Tools.RunningStatus = "toolsNotRunning", "guestToolsNotRunning"
	}

	ipBase := map[string]int{"PG-Web-110": 110, "PG-DB-120": 120, "PG-App-130": 130, "PG-Infra-100": 100, "PG-Backup-200": 200, "VM Network": 10}[def.net]
	ip := fmt.Sprintf("10.10.%d.%d", ipBase, 20+i)
	nicType := "VMXNET3"
	if def.name == "old-crm-01" {
		nicType = "E1000"
	}
	nic := inventory.NIC{Label: "Network adapter 1", Type: nicType, Network: def.net, MAC: fmt.Sprintf("00:50:56:a1:%02x:%02x", ipBase%256, i), Connected: def.on, StartConnected: true}
	if def.on {
		nic.IPs = []string{ip, fmt.Sprintf("fe80::250:56ff:fea1:%x", i)}
		vm.PrimaryIP = ip
	}
	vm.NICs = []inventory.NIC{nic}

	letters := []string{"C:\\", "D:\\", "E:\\"}
	for n, size := range def.disksGiB {
		disk := inventory.Disk{
			Label: fmt.Sprintf("Hard disk %d", n+1), CapacityBytes: size * gib, Thin: def.cluster != "Prod-A" || size < 1000,
			Datastore: ds, FileName: fmt.Sprintf("[%s] %s/%s_%d.vmdk", ds, def.name, def.name, n),
			Controller: fmt.Sprintf("SCSI %d:%d", n, 0), ControllerType: "PVSCSI", Mode: "persistent", Sharing: "sharingNone",
		}
		if n == 0 {
			disk.FileName = fmt.Sprintf("[%s] %s/%s.vmdk", ds, def.name, def.name)
		}
		vm.Disks = append(vm.Disks, disk)
		vm.ProvisionedBytes += disk.CapacityBytes
		used := size * gib * int64(35+(i+n)*17%50) / 100
		vm.UsedBytes += used
		if def.on {
			path := letters[min(n, 2)]
			if !windows {
				path = map[int]string{0: "/", 1: "/data", 2: "/srv"}[min(n, 2)]
			}
			vm.Partitions = append(vm.Partitions, inventory.Partition{Path: path, CapacityBytes: size*gib - gib/2, FreeBytes: size*gib - used})
		}
	}
	vm.ProvisionedBytes += def.memGiB * gib // swap file
	vm.Media = []inventory.MediaDevice{{Label: "CD/DVD drive 1", Kind: "CD/DVD", Type: "Client device", Backing: "Remote device"}}
	return vm
}

// applyStories adds the specific problems the demo is meant to show.
func applyStories(inv *inventory.Inventory, ago func(int) time.Time) {
	for i := range inv.VMs {
		vm := &inv.VMs[i]
		switch vm.Name {
		case "sql-prod-01":
			vm.Snapshots = []inventory.Snapshot{{Name: "Before CU14 patch", Description: "Rollback point for SQL Server CU14", Created: ago(79), SizeBytes: 212 * gib, PowerState: "poweredOff", Current: true}}
			vm.Tools.VersionStatus, vm.Tools.Version = "guestToolsNeedUpgrade", "12320"
			vm.HWVersion = "vmx-19"
			vm.CPUReservationMHz, vm.MemReservationMB = 4000, 128*1024
			vm.Partitions = append(vm.Partitions, inventory.Partition{Path: "L:\\", CapacityBytes: 500 * gib, FreeBytes: 21 * gib})
			vm.Annotation = "Owner: DBA team. Do not vMotion during business hours."
		case "app-erp-01":
			vm.Snapshots = []inventory.Snapshot{
				{Name: "pre-upgrade", Created: ago(40), SizeBytes: 48 * gib, Quiesced: true, PowerState: "poweredOn"},
				{Name: "post-upgrade-check", Created: ago(12), SizeBytes: 9 * gib, Quiesced: true, PowerState: "poweredOn", Parent: "pre-upgrade", Current: true},
			}
			vm.BalloonedMB = 6 * 1024
			vm.Media = []inventory.MediaDevice{{Label: "CD/DVD drive 1", Kind: "CD/DVD", Type: "Host device", Backing: "/vmfs/devices/cdrom/mpx.vmhba0:C0:T0:L0", Connected: true}}
		case "file-01":
			vm.Snapshots = []inventory.Snapshot{{Name: "backup-temp", Description: "Left behind by backup job", Created: ago(34), SizeBytes: 1126 * gib, Quiesced: true, PowerState: "poweredOn", Current: true}}
			vm.Tools.Status, vm.Tools.RunningStatus = "toolsNotRunning", "guestToolsNotRunning"
			vm.SwappedMB = 1228
			vm.Partitions[1].FreeBytes = 310 * gib
		case "web-prod-02":
			vm.Snapshots = []inventory.Snapshot{{Name: "test", Created: ago(2), SizeBytes: 3 * gib, PowerState: "poweredOn", Current: true}}
			vm.Media = []inventory.MediaDevice{{Label: "CD/DVD drive 1", Kind: "CD/DVD", Type: "ISO", Backing: "[iso-library] ubuntu-24.04-live-server-amd64.iso", Connected: true}}
		case "build-agent-07":
			vm.PowerState, vm.BootTime, vm.GuestOS, vm.PrimaryIP, vm.Partitions = "poweredOff", time.Time{}, "", "", nil
			vm.NICs[0].Connected, vm.NICs[0].IPs = false, nil
			vm.Tools = inventory.Tools{Status: "toolsNotInstalled", VersionStatus: "guestToolsNotInstalled", RunningStatus: "guestToolsNotRunning"}
			vm.CPULimitMHz = 2000
		case "old-crm-01":
			vm.Tools.VersionStatus, vm.Tools.Version = "guestToolsTooOld", "10346"
			vm.HWVersion = "vmx-11"
			vm.ConfigChanged = ago(605)
			vm.Annotation = "Decommission? Replaced by new CRM in 2025."
			vm.Media = append(vm.Media, inventory.MediaDevice{Label: "USB 1", Kind: "USB", Type: "Passthrough", Backing: "Dongle (vendor 0x0529)"})
		case "vdi-gold":
			vm.Annotation = "Golden image — convert to template?"
		}
	}
}

func demoPools(inv *inventory.Inventory) []inventory.ResourcePool {
	pools := []inventory.ResourcePool{
		{Name: "Production-High", Path: "Prod-A/Production-High", Cluster: "Prod-A", CPUShares: "high", MemShares: "high", CPULimitMHz: -1, MemReservationMB: 64 * 1024, MemLimitMB: -1, CPUExpandable: true, MemExpandable: true},
		{Name: "Production-Normal", Path: "Prod-A/Production-Normal", Cluster: "Prod-A", CPUShares: "normal", MemShares: "normal", CPULimitMHz: -1, MemLimitMB: -1, CPUExpandable: true, MemExpandable: true},
		{Name: "Production-Normal", Path: "Prod-B/Production-Normal", Cluster: "Prod-B", CPUShares: "normal", MemShares: "normal", CPULimitMHz: -1, MemLimitMB: -1, CPUExpandable: true, MemExpandable: true},
		{Name: "Dev-Sandbox", Path: "Dev/Dev-Sandbox", Cluster: "Dev", CPUShares: "low", MemShares: "low", CPULimitMHz: 20000, MemLimitMB: -1, CPUExpandable: false, MemExpandable: true},
	}
	for i := range pools {
		for _, vm := range inv.VMs {
			if vm.ResourcePool == pools[i].Path {
				pools[i].VMs++
			}
		}
	}
	return pools
}

func demoDatastores(inv *inventory.Inventory) []inventory.Datastore {
	hostsOf := func(clusters ...string) []string {
		var out []string
		for _, h := range inv.Hosts {
			for _, c := range clusters {
				if h.Cluster == c {
					out = append(out, h.Name)
				}
			}
		}
		return out
	}
	dss := []inventory.Datastore{
		{Name: "ds-prod-ssd-01", MoRef: "datastore-101", Type: "VMFS 6", URL: "ds:///vmfs/volumes/6541a1f2-0c9e3b10/", CapacityBytes: 20 * tib, FreeBytes: 1638 * gib, UncommittedBytes: 5734 * gib, Accessible: true, MaintenanceMode: "normal", Hosts: hostsOf("Prod-A", "Prod-B"), Extents: []string{"naa.600a09803831360e01"}},
		{Name: "ds-prod-ssd-02", MoRef: "datastore-102", Type: "VMFS 6", URL: "ds:///vmfs/volumes/6541a1f2-0c9e3b11/", CapacityBytes: 20 * tib, FreeBytes: 2765 * gib, UncommittedBytes: 2150 * gib, Accessible: true, MaintenanceMode: "normal", Hosts: hostsOf("Prod-A", "Prod-B"), Extents: []string{"naa.600a09803831360e02"}},
		{Name: "ds-prod-nl-01", MoRef: "datastore-103", Type: "NFS 4.1", URL: "ds:///vmfs/volumes/a1b2c3d4-e5f60718/", CapacityBytes: 60 * tib, FreeBytes: 22 * tib, UncommittedBytes: 3 * tib, Accessible: true, MaintenanceMode: "normal", Hosts: hostsOf("Prod-A", "Prod-B")},
		{Name: "ds-dev-01", MoRef: "datastore-104", Type: "vSAN", URL: "ds:///vmfs/volumes/vsan:52a1b2c3d4e5f607/", CapacityBytes: 32 * tib, FreeBytes: 14 * tib, UncommittedBytes: 8 * tib, Accessible: true, MaintenanceMode: "normal", Hosts: hostsOf("Dev")},
		{Name: "iso-library", MoRef: "datastore-105", Type: "NFS 3", URL: "ds:///vmfs/volumes/0f1e2d3c-4b5a6978/", CapacityBytes: 2 * tib, FreeBytes: 1300 * gib, Accessible: true, MaintenanceMode: "normal", Hosts: hostsOf("Prod-A", "Prod-B", "Dev")},
	}
	for i := range dss {
		for _, vm := range inv.VMs {
			if vm.Datastore == dss[i].Name {
				dss[i].VMCount++
			}
		}
	}
	return dss
}

func demoDVS() ([]inventory.DVSwitch, []inventory.DVPortGroup) {
	sw := []inventory.DVSwitch{
		{Name: "DSwitch-Prod", Version: "8.0.0", Vendor: "VMware, Inc.", Hosts: 12, MTU: 9000, Uplinks: 4, NIOC: true, PortGroups: 6, Ports: 520},
		{Name: "DSwitch-Dev", Version: "7.0.0", Vendor: "VMware, Inc.", Hosts: 6, MTU: 1500, Uplinks: 2, NIOC: false, PortGroups: 1, Ports: 64},
	}
	pg := []inventory.DVPortGroup{
		{Name: "PG-Infra-100", Switch: "DSwitch-Prod", VLAN: "100", Ports: 32, Binding: "Static", Teaming: "Route based on physical NIC load"},
		{Name: "PG-Web-110", Switch: "DSwitch-Prod", VLAN: "110", Ports: 128, Binding: "Static", Teaming: "Route based on physical NIC load"},
		{Name: "PG-DB-120", Switch: "DSwitch-Prod", VLAN: "120", Ports: 64, Binding: "Static", Teaming: "Route based on physical NIC load"},
		{Name: "PG-App-130", Switch: "DSwitch-Prod", VLAN: "130", Ports: 128, Binding: "Static", Teaming: "Route based on physical NIC load"},
		{Name: "PG-Backup-200", Switch: "DSwitch-Prod", VLAN: "200", Ports: 64, Binding: "Static", Teaming: "Route based on IP hash"},
		{Name: "PG-Trunk-Lab", Switch: "DSwitch-Prod", VLAN: "1000-1099", Ports: 8, Binding: "Ephemeral", Teaming: "Route based on originating virtual port"},
		{Name: "PG-Dev-Legacy", Switch: "DSwitch-Dev", VLAN: "90", Ports: 64, Binding: "Static", Teaming: "Route based on originating virtual port"},
	}
	return sw, pg
}

func demoFiles(inv *inventory.Inventory, now time.Time) []inventory.DatastoreFile {
	var files []inventory.DatastoreFile
	for _, vm := range inv.VMs {
		ds, dir := vm.Datastore, vm.Name+"/"
		files = append(files, inventory.DatastoreFile{Datastore: ds, Path: dir + vm.Name + ".vmx", Type: "VM configuration", SizeBytes: 4 << 10, Modified: vm.ConfigChanged})
		for _, d := range vm.Disks {
			files = append(files, inventory.DatastoreFile{Datastore: d.Datastore, Path: trimDS(d.FileName), Type: "Virtual disk", SizeBytes: d.CapacityBytes * 6 / 10, Modified: now})
		}
		for n, sn := range vm.Snapshots {
			files = append(files, inventory.DatastoreFile{Datastore: ds, Path: fmt.Sprintf("%s%s-%06d.vmdk", dir, vm.Name, n+1), Type: "Snapshot delta", SizeBytes: sn.SizeBytes, Modified: now})
		}
	}
	files = append(files,
		inventory.DatastoreFile{Datastore: "iso-library", Path: "ubuntu-24.04-live-server-amd64.iso", Type: "ISO image", SizeBytes: 2770 << 20, Modified: now.AddDate(0, -6, 0)},
		inventory.DatastoreFile{Datastore: "iso-library", Path: "windows-server-2022.iso", Type: "ISO image", SizeBytes: 5290 << 20, Modified: now.AddDate(-1, 0, 0)},
		inventory.DatastoreFile{Datastore: "ds-prod-nl-01", Path: "migr-tmp/file-02_1.vmdk", Type: "Virtual disk", SizeBytes: 300 * gib, Modified: now.AddDate(0, -12, 0), Orphan: "Not attached to any VM"},
		inventory.DatastoreFile{Datastore: "ds-dev-01", Path: "old-crm-02/old-crm-02.vmdk", Type: "Virtual disk", SizeBytes: 60 * gib, Modified: now.AddDate(-2, -8, 0), Orphan: "Not attached to any VM"},
		inventory.DatastoreFile{Datastore: "ds-dev-01", Path: "lab/web-old-000001.vmdk", Type: "Snapshot delta", SizeBytes: 52 * gib, Modified: now.AddDate(-1, -9, 0), Orphan: "Snapshot delta without a parent VM"},
		inventory.DatastoreFile{Datastore: "ds-prod-ssd-02", Path: "test-vm-9/test-vm-9.vmx", Type: "VM configuration", SizeBytes: 4 << 10, Modified: now.AddDate(-1, -4, 0), Orphan: "VM not in inventory"},
	)
	return files
}

func trimDS(path string) string {
	for i := range len(path) {
		if path[i] == ']' && i+2 <= len(path) {
			return path[i+2:]
		}
	}
	return path
}
