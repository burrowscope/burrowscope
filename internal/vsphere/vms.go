// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package vsphere

import (
	"context"
	"fmt"
	"path"
	"strings"

	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"

	"github.com/burrowscope/burrowscope/inventory"
)

// vmProps are the properties a VM is read with: only the parts vm() uses.
// The whole config (extraConfig, vApp properties, ...) or runtime
// (featureRequirement, ...) is tens of KiB per VM, gigabytes at 30,000.
var vmProps = []string{
	"name", "parent", "resourcePool",
	"config.uuid", "config.instanceUuid", "config.template", "config.files.vmPathName", "config.annotation",
	"config.guestId", "config.guestFullName", "config.firmware", "config.version", "config.changeTrackingEnabled",
	"config.modified", "config.hardware", "config.cpuHotAddEnabled", "config.memoryHotAddEnabled",
	"config.cpuAllocation", "config.memoryAllocation", "config.tools.toolsUpgradePolicy",
	"runtime.powerState", "runtime.connectionState", "runtime.bootTime", "runtime.host",
	"guest.guestFullName", "guest.hostName", "guest.ipAddress", "guest.toolsStatus", "guest.toolsVersionStatus2",
	"guest.toolsRunningStatus", "guest.toolsVersion", "guest.disk", "guest.net",
	"summary.quickStats.overallCpuUsage", "summary.quickStats.guestMemoryUsage", "summary.quickStats.balloonedMemory",
	"summary.quickStats.swappedMemory", "summary.storage", "summary.config.vmPathName", "snapshot", "layoutEx",
}

// collectVMs reads VMs a page at a time and converts each page before the
// next is read, so vCenter's answer for every VM is never held at once.
func (col *collector) collectVMs(ctx context.Context) error {
	return retrievePages(ctx, col.v, "VirtualMachine", vmProps, func(vms []mo.VirtualMachine) {
		for i := range vms {
			col.inv.VMs = append(col.inv.VMs, col.vm(&vms[i]))
		}
	})
}

func (col *collector) vm(m *mo.VirtualMachine) inventory.VM {
	vm := inventory.VM{
		Name: m.Name, MoRef: m.Self.Value,
		PowerState: string(m.Runtime.PowerState), Connection: string(m.Runtime.ConnectionState),
		Folder: col.folderPath(m.Parent), BootTime: derefTime(m.Runtime.BootTime),
		CPULimitMHz: -1, MemLimitMB: -1,
	}
	if m.Runtime.Host != nil {
		vm.Host = col.name(m.Runtime.Host)
		vm.Cluster = col.clusters[m.Runtime.Host.Value]
	}
	if m.ResourcePool != nil {
		vm.ResourcePool = col.pools[m.ResourcePool.Value]
	}
	qs := m.Summary.QuickStats
	vm.CPUUsageMHz = int64(qs.OverallCpuUsage)
	vm.ActiveMemMB = int64(qs.GuestMemoryUsage)
	vm.BalloonedMB = int64(qs.BalloonedMemory)
	vm.SwappedMB = int64(qs.SwappedMemory)
	if st := m.Summary.Storage; st != nil {
		vm.ProvisionedBytes = st.Committed + st.Uncommitted
		vm.UsedBytes = st.Committed
	}

	if g := m.Guest; g != nil {
		vm.GuestOS, vm.GuestHostname, vm.PrimaryIP = g.GuestFullName, g.HostName, g.IpAddress
		vm.Tools.Status = string(g.ToolsStatus) //nolint:staticcheck // still the only "not installed" signal on old hosts
		vm.Tools.VersionStatus, vm.Tools.RunningStatus, vm.Tools.Version = g.ToolsVersionStatus2, g.ToolsRunningStatus, g.ToolsVersion
		for _, d := range g.Disk {
			vm.Partitions = append(vm.Partitions, inventory.Partition{Path: d.DiskPath, CapacityBytes: d.Capacity, FreeBytes: d.FreeSpace})
		}
	}

	// Everything this VM owns, for orphan detection.
	if m.LayoutEx != nil {
		for _, f := range m.LayoutEx.File {
			col.referenced[f.Name] = true
		}
	}
	cfg := m.Config
	if cfg == nil || cfg.Files.VmPathName == "" {
		// Inaccessible or orphaned VMs have no config (read by parts, it
		// may come back empty rather than missing), but their files are
		// still theirs: claim the VMX from the summary and, as the disks
		// are unknown, its folder.
		if p := m.Summary.Config.VmPathName; p != "" {
			vm.VMXPath, vm.Datastore = p, dsFromPath(p)
			col.referenced[p] = true
			col.claimDir(p)
		}
		return vm
	}
	vm.UUID, vm.InstanceUUID, vm.Template = cfg.Uuid, cfg.InstanceUuid, cfg.Template
	vm.VMXPath = cfg.Files.VmPathName
	vm.Datastore = dsFromPath(vm.VMXPath)
	vm.Annotation, vm.GuestID, vm.ConfiguredOS = cfg.Annotation, cfg.GuestId, cfg.GuestFullName
	vm.Firmware, vm.HWVersion, vm.CBTEnabled = cfg.Firmware, cfg.Version, deref(cfg.ChangeTrackingEnabled)
	vm.ConfigChanged = cfg.Modified.UTC()
	vm.VCPU, vm.CoresPerSocket, vm.MemoryMB = int(cfg.Hardware.NumCPU), int(deref(cfg.Hardware.NumCoresPerSocket)), int64(cfg.Hardware.MemoryMB)
	vm.CPUHotAdd, vm.MemHotAdd = deref(cfg.CpuHotAddEnabled), deref(cfg.MemoryHotAddEnabled)
	if a := cfg.CpuAllocation; a != nil {
		vm.CPUReservationMHz, vm.CPULimitMHz, vm.CPUShares = deref(a.Reservation), limit(a.Limit), shares(a.Shares)
	}
	if a := cfg.MemoryAllocation; a != nil {
		vm.MemReservationMB, vm.MemLimitMB, vm.MemShares = deref(a.Reservation), limit(a.Limit), shares(a.Shares)
	}
	if cfg.Tools != nil {
		vm.Tools.UpgradePolicy = cfg.Tools.ToolsUpgradePolicy
	}

	col.devices(&vm, cfg.Hardware.Device, m.Guest)
	vm.Snapshots = snapshots(m.Snapshot, m.LayoutEx)

	col.referenced[vm.VMXPath] = true
	for _, d := range vm.Disks {
		col.referenced[d.FileName] = true
	}
	if m.LayoutEx == nil {
		// Without the layout only each disk's top file is known; its
		// snapshot parents sit beside it or the VMX, so claim those folders.
		col.claimDir(vm.VMXPath)
		for _, d := range vm.Disks {
			col.claimDir(d.FileName)
		}
	}
	return vm
}

// claimDir marks the folder of "[ds] dir/file" as owned, so no file
// directly in it is called an orphan. Folders below it are not claimed:
// a VMX in a shared folder must not hide other VMs' leftovers. A file in
// the datastore root would claim the whole datastore, so it claims nothing.
func (col *collector) claimDir(p string) {
	if i := strings.Index(p, "] "); i > 0 {
		if dir := path.Dir(p[i+2:]); dir != "." && dir != "/" {
			col.ownedDirs[p[:i+2]+dir] = true
		}
	}
}

func (col *collector) devices(vm *inventory.VM, devs []types.BaseVirtualDevice, guest *types.GuestInfo) {
	controllers := map[int32]controller{}
	for _, d := range devs {
		if c, ok := d.(types.BaseVirtualController); ok {
			controllers[d.GetVirtualDevice().Key] = controller{controllerName(d, c.GetVirtualController().BusNumber), controllerType(d)}
		}
	}
	guestIPs := map[string][]string{}
	if guest != nil {
		for _, n := range guest.Net {
			guestIPs[strings.ToLower(n.MacAddress)] = n.IpAddress
		}
	}

	for _, d := range devs {
		dev := d.GetVirtualDevice()
		label := ""
		if dev.DeviceInfo != nil {
			label = dev.DeviceInfo.GetDescription().Label
		}
		connected := dev.Connectable != nil && dev.Connectable.Connected

		switch t := d.(type) {
		case *types.VirtualDisk:
			vm.Disks = append(vm.Disks, col.disk(t, label, controllers))
		case types.BaseVirtualEthernetCard:
			card := t.GetVirtualEthernetCard()
			vm.NICs = append(vm.NICs, inventory.NIC{
				Label: label, Type: nicType(d), Network: col.network(card.Backing), MAC: card.MacAddress,
				Connected: connected, StartConnected: dev.Connectable != nil && dev.Connectable.StartConnected,
				IPs: guestIPs[strings.ToLower(card.MacAddress)],
			})
		case *types.VirtualCdrom:
			md := inventory.MediaDevice{Label: label, Kind: "CD/DVD", Connected: connected}
			switch b := t.Backing.(type) {
			case *types.VirtualCdromIsoBackingInfo:
				md.Type, md.Backing = "ISO", b.FileName
			case *types.VirtualCdromAtapiBackingInfo:
				md.Type, md.Backing = "Host device", b.DeviceName
			case *types.VirtualCdromRemotePassthroughBackingInfo, *types.VirtualCdromRemoteAtapiBackingInfo:
				md.Type, md.Backing = "Client device", "Remote device"
			}
			vm.Media = append(vm.Media, md)
		case *types.VirtualUSB:
			md := inventory.MediaDevice{Label: label, Kind: "USB", Type: "Passthrough", Connected: t.Connected}
			if b, ok := t.Backing.(*types.VirtualUSBUSBBackingInfo); ok {
				md.Backing = b.DeviceName
			}
			vm.Media = append(vm.Media, md)
		}
	}
}

type controller struct{ name, typ string }

func controllerName(d types.BaseVirtualDevice, bus int32) string {
	var kind string
	switch d.(type) {
	case *types.VirtualIDEController:
		kind = "IDE"
	case *types.VirtualAHCIController:
		kind = "SATA"
	case *types.VirtualNVMEController:
		kind = "NVMe"
	case *types.ParaVirtualSCSIController, *types.VirtualLsiLogicController, *types.VirtualLsiLogicSASController, *types.VirtualBusLogicController:
		kind = "SCSI"
	default:
		return ""
	}
	return fmt.Sprintf("%s %d", kind, bus)
}

func controllerType(d types.BaseVirtualDevice) string {
	switch d.(type) {
	case *types.ParaVirtualSCSIController:
		return "PVSCSI"
	case *types.VirtualLsiLogicSASController:
		return "LSI Logic SAS"
	case *types.VirtualLsiLogicController:
		return "LSI Logic"
	case *types.VirtualBusLogicController:
		return "BusLogic"
	case *types.VirtualNVMEController:
		return "NVMe"
	case *types.VirtualAHCIController:
		return "SATA"
	case *types.VirtualIDEController:
		return "IDE"
	}
	return ""
}

func (col *collector) disk(d *types.VirtualDisk, label string, controllers map[int32]controller) inventory.Disk {
	disk := inventory.Disk{Label: label, CapacityBytes: d.CapacityInBytes}
	if c, ok := controllers[d.ControllerKey]; ok {
		disk.Controller, disk.ControllerType = c.name, c.typ
		if d.UnitNumber != nil {
			disk.Controller = fmt.Sprintf("%s:%d", c.name, *d.UnitNumber)
		}
	}
	if fb, ok := d.Backing.(types.BaseVirtualDeviceFileBackingInfo); ok {
		b := fb.GetVirtualDeviceFileBackingInfo()
		disk.FileName = b.FileName
		if b.Datastore != nil {
			disk.Datastore = col.dsNames[b.Datastore.Value]
		}
	}
	switch b := d.Backing.(type) {
	case *types.VirtualDiskFlatVer2BackingInfo:
		disk.Thin, disk.Mode, disk.Sharing = deref(b.ThinProvisioned), b.DiskMode, b.Sharing
	case *types.VirtualDiskSeSparseBackingInfo:
		disk.Thin, disk.Mode = true, b.DiskMode
	case *types.VirtualDiskSparseVer2BackingInfo:
		disk.Thin, disk.Mode = true, b.DiskMode
	case *types.VirtualDiskRawDiskMappingVer1BackingInfo:
		disk.Mode, disk.Sharing = b.DiskMode, b.Sharing
		disk.RDM = b.CompatibilityMode
	}
	if disk.Datastore == "" {
		disk.Datastore = dsFromPath(disk.FileName)
	}
	return disk
}

func nicType(d types.BaseVirtualDevice) string {
	switch d.(type) {
	case *types.VirtualVmxnet3Vrdma:
		return "PVRDMA"
	case *types.VirtualVmxnet3:
		return "VMXNET3"
	case *types.VirtualVmxnet2:
		return "VMXNET2"
	case *types.VirtualVmxnet:
		return "VMXNET"
	case *types.VirtualE1000e:
		return "E1000E"
	case *types.VirtualE1000:
		return "E1000"
	case *types.VirtualPCNet32:
		return "PCNet32"
	case *types.VirtualSriovEthernetCard:
		return "SR-IOV"
	}
	return "Other"
}

func (col *collector) network(b types.BaseVirtualDeviceBackingInfo) string {
	switch t := b.(type) {
	case *types.VirtualEthernetCardNetworkBackingInfo:
		return t.DeviceName
	case *types.VirtualEthernetCardDistributedVirtualPortBackingInfo:
		if n, ok := col.dvpgName[t.Port.PortgroupKey]; ok {
			return n
		}
		return t.Port.PortgroupKey
	case *types.VirtualEthernetCardOpaqueNetworkBackingInfo:
		return t.OpaqueNetworkId
	}
	return ""
}

// snapshots flattens the snapshot tree and estimates each snapshot's size:
// its memory/state files plus the delta disks written after it was taken,
// as vCenter counts it. A snapshot's layout lists the disk chain it froze,
// so what was written after it is in its children's chains (or, for the
// current snapshot, the live disk) but not in its own. The base disk is
// in every chain, so no snapshot is charged for it. Chains are compared
// per disk (by key): a disk added after the snapshot is not in its layout
// at all, and its whole base disk must not be charged to it.
func snapshots(info *types.VirtualMachineSnapshotInfo, layout *types.VirtualMachineFileLayoutEx) []inventory.Snapshot {
	if info == nil {
		return nil
	}
	size := map[int32]int64{}
	if layout != nil {
		for _, f := range layout.File {
			size[f.Key] = f.Size
		}
	}
	// chain gives the file keys of each disk's chain, by disk key.
	chain := func(disks []types.VirtualMachineFileLayoutExDiskLayout) map[int32]map[int32]bool {
		out := map[int32]map[int32]bool{}
		for _, d := range disks {
			keys := map[int32]bool{}
			for _, u := range d.Chain {
				for _, k := range u.FileKey {
					keys[k] = true
				}
			}
			out[d.Key] = keys
		}
		return out
	}
	layouts := map[string]types.VirtualMachineFileLayoutExSnapshotLayout{}
	if layout != nil {
		for _, l := range layout.Snapshot {
			layouts[l.Key.Value] = l
		}
	}
	// written adds to after the files in later chains that are not in
	// own, for the disks the snapshot froze.
	written := func(after map[int32]bool, own, later map[int32]map[int32]bool) {
		for disk, files := range later {
			if mine, ok := own[disk]; ok {
				for k := range files {
					if !mine[k] {
						after[k] = true
					}
				}
			}
		}
	}

	var out []inventory.Snapshot
	var walk func(trees []types.VirtualMachineSnapshotTree, parent string, depth int)
	walk = func(trees []types.VirtualMachineSnapshotTree, parent string, depth int) {
		if depth > 64 {
			return
		}
		for _, t := range trees {
			s := inventory.Snapshot{
				Name: t.Name, Description: t.Description, Created: t.CreateTime.UTC(), Quiesced: t.Quiesced,
				PowerState: string(t.State), Parent: parent,
				Current: info.CurrentSnapshot != nil && info.CurrentSnapshot.Value == t.Snapshot.Value,
			}
			if l, ok := layouts[t.Snapshot.Value]; ok {
				own, after := chain(l.Disk), map[int32]bool{}
				for _, c := range t.ChildSnapshotList {
					if cl, ok := layouts[c.Snapshot.Value]; ok {
						written(after, own, chain(cl.Disk))
					}
				}
				if s.Current && layout != nil {
					written(after, own, chain(layout.Disk))
				}
				s.SizeBytes = size[l.DataKey]
				for k := range after {
					s.SizeBytes += size[k]
				}
				memory := l.MemoryKey >= 0
				if memory {
					s.SizeBytes += size[l.MemoryKey]
				}
				s.Memory = &memory
			}
			out = append(out, s)
			walk(t.ChildSnapshotList, t.Name, depth+1)
		}
	}
	walk(info.RootSnapshotList, "", 0)
	return out
}
