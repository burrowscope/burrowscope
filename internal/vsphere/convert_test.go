// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package vsphere

import (
	"errors"
	"io"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/soap"
	"github.com/vmware/govmomi/vim25/types"

	"github.com/burrowscope/burrowscope/inventory"
)

// These tests build the govmomi structs vcsim never produces (snapshots,
// RDMs, FC HBAs, multipathed LUNs, ...) and check the conversion into
// inventory fields directly.

func newTestCollector() *collector {
	return &collector{
		c:   &vim25.Client{},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		inv: &inventory.Inventory{},
		entities: map[types.ManagedObjectReference]entity{
			ref("Folder", "group-v1"):   {name: "vm", typ: "Folder", parent: refp("Datacenter", "dc-1")},
			ref("Datacenter", "dc-1"):   {name: "DC1", typ: "Datacenter"},
			ref("Folder", "group-v2"):   {name: "Linux", typ: "Folder", parent: refp("Folder", "group-v1")},
			ref("HostSystem", "host-1"): {name: "esx01", typ: "HostSystem"},
		},
		clusters:   map[string]string{"host-1": "Prod"},
		dsNames:    map[string]string{"datastore-1": "ds-ssd"},
		lunDS:      map[string]string{"naa.600a": "ds-san"},
		dvsNames:   map[string]string{},
		dvpgName:   map[string]string{"dvportgroup-10": "dvpg-web"},
		pools:      map[string]string{"resgroup-5": "Prod/Resources/Web"},
		referenced: map[string]bool{},
		ownedDirs:  map[string]bool{},
	}
}

func ref(typ, val string) types.ManagedObjectReference {
	return types.ManagedObjectReference{Type: typ, Value: val}
}

func refp(typ, val string) *types.ManagedObjectReference {
	r := ref(typ, val)
	return &r
}

func dev(key int32, label string, connected bool) types.VirtualDevice {
	return types.VirtualDevice{
		Key: key, DeviceInfo: &types.Description{Label: label},
		Connectable: &types.VirtualDeviceConnectInfo{Connected: connected, StartConnected: true},
	}
}

func TestVMConversion(t *testing.T) {
	col := newTestCollector()
	boot := time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("x", 3600))
	unit := int32(1)
	scsi := &types.ParaVirtualSCSIController{}
	scsi.Key, scsi.BusNumber = 1000, 0
	sata := &types.VirtualAHCIController{}
	sata.Key, sata.BusNumber = 15000, 2

	flat := &types.VirtualDisk{CapacityInBytes: 10 << 30}
	flat.VirtualDevice = dev(2000, "Hard disk 1", true)
	flat.ControllerKey, flat.UnitNumber = 1000, &unit
	flat.Backing = &types.VirtualDiskFlatVer2BackingInfo{
		VirtualDeviceFileBackingInfo: types.VirtualDeviceFileBackingInfo{FileName: "[ds-ssd] web/web.vmdk", Datastore: refp("Datastore", "datastore-1")},
		DiskMode:                     "persistent", ThinProvisioned: types.NewBool(true), Sharing: "sharingNone",
	}
	rdm := &types.VirtualDisk{CapacityInBytes: 1 << 40}
	rdm.VirtualDevice = dev(2001, "Hard disk 2", true)
	rdm.ControllerKey = 15000 // no unit number: controller name only
	rdm.Backing = &types.VirtualDiskRawDiskMappingVer1BackingInfo{
		VirtualDeviceFileBackingInfo: types.VirtualDeviceFileBackingInfo{FileName: "[ds-san] web/web_1.vmdk"},
		CompatibilityMode:            "physicalMode", DiskMode: "independent_persistent", Sharing: "sharingMultiWriter",
	}
	sparse := &types.VirtualDisk{}
	sparse.VirtualDevice = dev(2002, "Hard disk 3", true)
	sparse.ControllerKey = 9999 // unknown controller
	sparse.Backing = &types.VirtualDiskSeSparseBackingInfo{
		VirtualDeviceFileBackingInfo: types.VirtualDeviceFileBackingInfo{FileName: "[ds-ssd] web/web_2.vmdk"}, DiskMode: "persistent",
	}
	sparse2 := &types.VirtualDisk{}
	sparse2.VirtualDevice = dev(2003, "Hard disk 4", true)
	sparse2.Backing = &types.VirtualDiskSparseVer2BackingInfo{
		VirtualDeviceFileBackingInfo: types.VirtualDeviceFileBackingInfo{FileName: "no-brackets.vmdk"}, DiskMode: "nonpersistent",
	}

	vmx3 := &types.VirtualVmxnet3{}
	vmx3.VirtualDevice = dev(4000, "Network adapter 1", true)
	vmx3.MacAddress = "00:50:56:AA:BB:01"
	vmx3.Backing = &types.VirtualEthernetCardNetworkBackingInfo{VirtualDeviceDeviceBackingInfo: types.VirtualDeviceDeviceBackingInfo{DeviceName: "VM Network"}}
	e1000e := &types.VirtualE1000e{}
	e1000e.VirtualDevice = dev(4001, "Network adapter 2", false)
	e1000e.MacAddress = "00:50:56:aa:bb:02"
	e1000e.Backing = &types.VirtualEthernetCardDistributedVirtualPortBackingInfo{Port: types.DistributedVirtualSwitchPortConnection{PortgroupKey: "dvportgroup-10"}}
	unknownPG := &types.VirtualE1000{}
	unknownPG.VirtualDevice = dev(4002, "Network adapter 3", true)
	unknownPG.Backing = &types.VirtualEthernetCardDistributedVirtualPortBackingInfo{Port: types.DistributedVirtualSwitchPortConnection{PortgroupKey: "dvportgroup-99"}}
	opaque := &types.VirtualSriovEthernetCard{}
	opaque.VirtualDevice = dev(4003, "Network adapter 4", true)
	opaque.Backing = &types.VirtualEthernetCardOpaqueNetworkBackingInfo{OpaqueNetworkId: "nsx-seg-1"}

	iso := &types.VirtualCdrom{}
	iso.VirtualDevice = dev(3000, "CD/DVD drive 1", true)
	iso.Backing = &types.VirtualCdromIsoBackingInfo{VirtualDeviceFileBackingInfo: types.VirtualDeviceFileBackingInfo{FileName: "[iso] tools.iso"}}
	remote := &types.VirtualCdrom{}
	remote.VirtualDevice = dev(3001, "CD/DVD drive 2", false)
	remote.Backing = &types.VirtualCdromRemotePassthroughBackingInfo{}
	usb := &types.VirtualUSB{Connected: true}
	usb.VirtualDevice = dev(5000, "USB 1", false)
	usb.Backing = &types.VirtualUSBUSBBackingInfo{VirtualDeviceDeviceBackingInfo: types.VirtualDeviceDeviceBackingInfo{DeviceName: "path:1/0"}}
	keyboard := &types.VirtualKeyboard{} // ignored
	keyboard.Key = 600

	m := &mo.VirtualMachine{
		ManagedEntity: mo.ManagedEntity{
			ExtensibleManagedObject: mo.ExtensibleManagedObject{Self: ref("VirtualMachine", "vm-42")},
			Name:                    "web", Parent: refp("Folder", "group-v2"),
		},
		ResourcePool: refp("ResourcePool", "resgroup-5"),
		Runtime: types.VirtualMachineRuntimeInfo{
			PowerState: types.VirtualMachinePowerStatePoweredOn, ConnectionState: types.VirtualMachineConnectionStateConnected,
			Host: refp("HostSystem", "host-1"), BootTime: &boot,
		},
		Summary: types.VirtualMachineSummary{
			QuickStats: types.VirtualMachineQuickStats{OverallCpuUsage: 250, GuestMemoryUsage: 512, BalloonedMemory: 64, SwappedMemory: 32},
			Storage:    &types.VirtualMachineStorageSummary{Committed: 7, Uncommitted: 3},
		},
		Guest: &types.GuestInfo{
			GuestFullName: "Ubuntu Linux (64-bit)", HostName: "web.lab", IpAddress: "10.0.0.5",
			ToolsStatus: types.VirtualMachineToolsStatusToolsOk, ToolsVersionStatus2: "guestToolsCurrent",
			ToolsRunningStatus: "guestToolsRunning", ToolsVersion: "12345",
			Disk: []types.GuestDiskInfo{{DiskPath: "/", Capacity: 100, FreeSpace: 40}},
			Net:  []types.GuestNicInfo{{MacAddress: "00:50:56:aa:bb:01", IpAddress: []string{"10.0.0.5", "fe80::1"}}},
		},
		Config: &types.VirtualMachineConfigInfo{
			Uuid: "uuid-1", InstanceUuid: "iuuid-1", Template: false,
			Files:      types.VirtualMachineFileInfo{VmPathName: "[ds-ssd] web/web.vmx"},
			Annotation: "owner: team", GuestId: "ubuntu64Guest", GuestFullName: "Ubuntu (configured)",
			Firmware: "efi", Version: "vmx-21", ChangeTrackingEnabled: types.NewBool(true),
			Modified: boot,
			Hardware: types.VirtualHardware{
				NumCPU: 4, NumCoresPerSocket: types.NewInt32(2), MemoryMB: 8192,
				Device: []types.BaseVirtualDevice{scsi, sata, flat, rdm, sparse, sparse2, vmx3, e1000e, unknownPG, opaque, iso, remote, usb, keyboard},
			},
			CpuHotAddEnabled: types.NewBool(true),
			CpuAllocation:    &types.ResourceAllocationInfo{Reservation: types.NewInt64(1000), Limit: types.NewInt64(4000), Shares: &types.SharesInfo{Level: types.SharesLevelCustom, Shares: 3000}},
			MemoryAllocation: &types.ResourceAllocationInfo{Reservation: types.NewInt64(2048), Shares: &types.SharesInfo{Level: types.SharesLevelHigh}},
			Tools:            &types.ToolsConfigInfo{ToolsUpgradePolicy: "upgradeAtPowerCycle"},
		},
		LayoutEx: &types.VirtualMachineFileLayoutEx{File: []types.VirtualMachineFileLayoutExFileInfo{{Name: "[ds-ssd] web/web.nvram"}}},
	}

	vm := col.vm(m)

	if vm.Name != "web" || vm.MoRef != "vm-42" || vm.PowerState != "poweredOn" || vm.Connection != "connected" {
		t.Errorf("identity: %+v", vm)
	}
	if vm.Folder != "DC1/Linux" || vm.Host != "esx01" || vm.Cluster != "Prod" || vm.ResourcePool != "Prod/Resources/Web" {
		t.Errorf("placement: folder=%q host=%q cluster=%q pool=%q", vm.Folder, vm.Host, vm.Cluster, vm.ResourcePool)
	}
	if !vm.BootTime.Equal(boot) || vm.BootTime.Location() != time.UTC || !vm.ConfigChanged.Equal(boot) {
		t.Errorf("times: boot=%v changed=%v", vm.BootTime, vm.ConfigChanged)
	}
	if vm.CPUUsageMHz != 250 || vm.ActiveMemMB != 512 || vm.BalloonedMB != 64 || vm.SwappedMB != 32 || vm.ProvisionedBytes != 10 || vm.UsedBytes != 7 {
		t.Errorf("stats: %+v", vm)
	}
	wantTools := inventory.Tools{Status: "toolsOk", VersionStatus: "guestToolsCurrent", RunningStatus: "guestToolsRunning", Version: "12345", UpgradePolicy: "upgradeAtPowerCycle"}
	if vm.Tools != wantTools {
		t.Errorf("tools = %+v", vm.Tools)
	}
	if vm.GuestOS != "Ubuntu Linux (64-bit)" || vm.GuestHostname != "web.lab" || vm.PrimaryIP != "10.0.0.5" ||
		!reflect.DeepEqual(vm.Partitions, []inventory.Partition{{Path: "/", CapacityBytes: 100, FreeBytes: 40}}) {
		t.Errorf("guest: %+v", vm)
	}
	if vm.UUID != "uuid-1" || vm.InstanceUUID != "iuuid-1" || vm.VMXPath != "[ds-ssd] web/web.vmx" || vm.Datastore != "ds-ssd" ||
		vm.Annotation != "owner: team" || vm.GuestID != "ubuntu64Guest" || vm.ConfiguredOS != "Ubuntu (configured)" ||
		vm.Firmware != "efi" || vm.HWVersion != "vmx-21" || !vm.CBTEnabled {
		t.Errorf("config: %+v", vm)
	}
	if vm.VCPU != 4 || vm.CoresPerSocket != 2 || vm.MemoryMB != 8192 || !vm.CPUHotAdd || vm.MemHotAdd {
		t.Errorf("hardware: %+v", vm)
	}
	if vm.CPUReservationMHz != 1000 || vm.CPULimitMHz != 4000 || vm.CPUShares != "custom (3000)" ||
		vm.MemReservationMB != 2048 || vm.MemLimitMB != -1 || vm.MemShares != "high" {
		t.Errorf("allocation: %+v", vm)
	}

	wantDisks := []inventory.Disk{
		{Label: "Hard disk 1", CapacityBytes: 10 << 30, Thin: true, Datastore: "ds-ssd", FileName: "[ds-ssd] web/web.vmdk", Controller: "SCSI 0:1", ControllerType: "PVSCSI", Mode: "persistent", Sharing: "sharingNone"},
		{Label: "Hard disk 2", CapacityBytes: 1 << 40, RDM: "physicalMode", Datastore: "ds-san", FileName: "[ds-san] web/web_1.vmdk", Controller: "SATA 2", ControllerType: "SATA", Mode: "independent_persistent", Sharing: "sharingMultiWriter"},
		{Label: "Hard disk 3", Thin: true, Datastore: "ds-ssd", FileName: "[ds-ssd] web/web_2.vmdk", Mode: "persistent"},
		{Label: "Hard disk 4", Thin: true, FileName: "no-brackets.vmdk", Mode: "nonpersistent"},
	}
	if !reflect.DeepEqual(vm.Disks, wantDisks) {
		t.Errorf("disks:\n got %+v\nwant %+v", vm.Disks, wantDisks)
	}
	wantNICs := []inventory.NIC{
		{Label: "Network adapter 1", Type: "VMXNET3", Network: "VM Network", MAC: "00:50:56:AA:BB:01", Connected: true, StartConnected: true, IPs: []string{"10.0.0.5", "fe80::1"}},
		{Label: "Network adapter 2", Type: "E1000E", Network: "dvpg-web", MAC: "00:50:56:aa:bb:02", StartConnected: true},
		{Label: "Network adapter 3", Type: "E1000", Network: "dvportgroup-99", Connected: true, StartConnected: true},
		{Label: "Network adapter 4", Type: "SR-IOV", Network: "nsx-seg-1", Connected: true, StartConnected: true},
	}
	if !reflect.DeepEqual(vm.NICs, wantNICs) {
		t.Errorf("NICs:\n got %+v\nwant %+v", vm.NICs, wantNICs)
	}
	wantMedia := []inventory.MediaDevice{
		{Label: "CD/DVD drive 1", Kind: "CD/DVD", Type: "ISO", Backing: "[iso] tools.iso", Connected: true},
		{Label: "CD/DVD drive 2", Kind: "CD/DVD", Type: "Client device", Backing: "Remote device"},
		{Label: "USB 1", Kind: "USB", Type: "Passthrough", Backing: "path:1/0", Connected: true},
	}
	if !reflect.DeepEqual(vm.Media, wantMedia) {
		t.Errorf("media:\n got %+v\nwant %+v", vm.Media, wantMedia)
	}
	for _, p := range []string{"[ds-ssd] web/web.vmx", "[ds-ssd] web/web.vmdk", "[ds-san] web/web_1.vmdk", "[ds-ssd] web/web.nvram"} {
		if !col.referenced[p] {
			t.Errorf("%s not marked referenced", p)
		}
	}
}

func TestVMWithoutConfig(t *testing.T) {
	col := newTestCollector()
	m := &mo.VirtualMachine{
		ManagedEntity: mo.ManagedEntity{ExtensibleManagedObject: mo.ExtensibleManagedObject{Self: ref("VirtualMachine", "vm-9")}, Name: "lost"},
		Runtime:       types.VirtualMachineRuntimeInfo{ConnectionState: types.VirtualMachineConnectionStateInaccessible},
	}
	vm := col.vm(m)
	if vm.Name != "lost" || vm.Connection != "inaccessible" || vm.VCPU != 0 || vm.CPULimitMHz != -1 || vm.MemLimitMB != -1 ||
		vm.Host != "" || vm.Disks != nil || len(col.referenced) != 0 {
		t.Errorf("inaccessible VM: %+v, referenced %v", vm, col.referenced)
	}

	// Without config its files must still not be judged orphans: the
	// summary's VMX path claims the VMX and its own folder (not folders
	// below it), layoutEx the rest.
	col = newTestCollector()
	m.Summary.Config.VmPathName = "[ds-ssd] lost/lost.vmx"
	m.LayoutEx = &types.VirtualMachineFileLayoutEx{File: []types.VirtualMachineFileLayoutExFileInfo{{Name: "[ds-other] lost/lost_1.vmdk"}}}
	vm = col.vm(m)
	if vm.VMXPath != "[ds-ssd] lost/lost.vmx" || vm.Datastore != "ds-ssd" {
		t.Errorf("VMX path from summary: %q on %q", vm.VMXPath, vm.Datastore)
	}
	for _, f := range []struct {
		ds, rel string
		used    bool
	}{
		{"ds-ssd", "lost/lost.vmx", true}, {"ds-ssd", "lost/lost.vmdk", true}, {"ds-ssd", "lost/sub/x.vmdk", false},
		{"ds-other", "lost/lost_1.vmdk", true}, {"ds-other", "lost/lost.vmdk", false},
		{"ds-ssd", "lostx/lostx.vmdk", false}, {"ds-ssd", "stray.vmdk", false},
	} {
		if got := col.inUse(f.ds, f.rel); got != f.used {
			t.Errorf("inUse(%s, %s) = %v, want %v", f.ds, f.rel, got, f.used)
		}
	}
	// A VMX in the datastore root must not claim the whole datastore.
	col = newTestCollector()
	m.Summary.Config.VmPathName, m.LayoutEx = "[ds-ssd] lost.vmx", nil
	col.vm(m)
	if !col.inUse("ds-ssd", "lost.vmx") || col.inUse("ds-ssd", "stray.vmdk") {
		t.Errorf("root VMX: owned dirs %v", col.ownedDirs)
	}
	// A VMX in a shared folder must not hide orphans in its subfolders.
	col = newTestCollector()
	m.Summary.Config.VmPathName = "[ds-ssd] vms/lost.vmx"
	col.vm(m)
	if !col.inUse("ds-ssd", "vms/lost.vmdk") || col.inUse("ds-ssd", "vms/old-vm/old-vm.vmdk") {
		t.Errorf("shared folder: owned dirs %v", col.ownedDirs)
	}
}

// Without layoutEx (no permission, old host) only each disk's top file is
// known, so a snapshot's parent disks would look orphaned: the folders of
// the VMX and of each disk are claimed instead. With layoutEx, none are.
func TestVMWithoutLayoutClaimsItsFolders(t *testing.T) {
	disk := &types.VirtualDisk{CapacityInBytes: 1}
	disk.Backing = &types.VirtualDiskFlatVer2BackingInfo{VirtualDeviceFileBackingInfo: types.VirtualDeviceFileBackingInfo{FileName: "[ds-ssd] web/web-000001.vmdk"}}
	data := &types.VirtualDisk{CapacityInBytes: 1}
	data.Backing = &types.VirtualDiskFlatVer2BackingInfo{VirtualDeviceFileBackingInfo: types.VirtualDeviceFileBackingInfo{FileName: "[ds-data] web/web_1-000001.vmdk"}}
	m := &mo.VirtualMachine{
		ManagedEntity: mo.ManagedEntity{ExtensibleManagedObject: mo.ExtensibleManagedObject{Self: ref("VirtualMachine", "vm-7")}, Name: "web"},
		Config: &types.VirtualMachineConfigInfo{
			Files:    types.VirtualMachineFileInfo{VmPathName: "[ds-ssd] web/web.vmx"},
			Hardware: types.VirtualHardware{Device: []types.BaseVirtualDevice{disk, data}},
		},
	}
	col := newTestCollector()
	col.vm(m)
	for _, f := range []struct {
		ds, rel string
		used    bool
	}{
		{"ds-ssd", "web/web.vmdk", true}, {"ds-data", "web/web_1.vmdk", true},
		{"ds-ssd", "web/old/old.vmdk", false}, {"ds-ssd", "other/other.vmdk", false},
	} {
		if got := col.inUse(f.ds, f.rel); got != f.used {
			t.Errorf("without layout: inUse(%s, %s) = %v, want %v", f.ds, f.rel, got, f.used)
		}
	}
	col = newTestCollector()
	m.LayoutEx = &types.VirtualMachineFileLayoutEx{}
	col.vm(m)
	if len(col.ownedDirs) != 0 {
		t.Errorf("with layout: owned dirs %v", col.ownedDirs)
	}
}

func TestNICAndControllerTypes(t *testing.T) {
	nics := map[types.BaseVirtualDevice]string{
		&types.VirtualVmxnet3Vrdma{}: "PVRDMA", &types.VirtualVmxnet3{}: "VMXNET3", &types.VirtualVmxnet2{}: "VMXNET2",
		&types.VirtualVmxnet{}: "VMXNET", &types.VirtualE1000e{}: "E1000E", &types.VirtualE1000{}: "E1000",
		&types.VirtualPCNet32{}: "PCNet32", &types.VirtualSriovEthernetCard{}: "SR-IOV", &types.VirtualDisk{}: "Other",
	}
	for d, want := range nics {
		if got := nicType(d); got != want {
			t.Errorf("nicType(%T) = %q, want %q", d, got, want)
		}
	}
	ctrls := []struct {
		d          types.BaseVirtualDevice
		name, kind string
	}{
		{&types.VirtualIDEController{}, "IDE 1", "IDE"},
		{&types.VirtualAHCIController{}, "SATA 1", "SATA"},
		{&types.VirtualNVMEController{}, "NVMe 1", "NVMe"},
		{&types.ParaVirtualSCSIController{}, "SCSI 1", "PVSCSI"},
		{&types.VirtualLsiLogicController{}, "SCSI 1", "LSI Logic"},
		{&types.VirtualLsiLogicSASController{}, "SCSI 1", "LSI Logic SAS"},
		{&types.VirtualBusLogicController{}, "SCSI 1", "BusLogic"},
		{&types.VirtualPCIController{}, "", ""},
	}
	for _, c := range ctrls {
		if n, k := controllerName(c.d, 1), controllerType(c.d); n != c.name || k != c.kind {
			t.Errorf("%T: name %q type %q, want %q %q", c.d, n, k, c.name, c.kind)
		}
	}
	col := newTestCollector()
	if got := col.network(&types.VirtualEthernetCardLegacyNetworkBackingInfo{}); got != "" {
		t.Errorf("unknown backing network = %q", got)
	}
	atapi := &types.VirtualCdrom{}
	atapi.Backing = &types.VirtualCdromAtapiBackingInfo{VirtualDeviceDeviceBackingInfo: types.VirtualDeviceDeviceBackingInfo{DeviceName: "/dev/cdrom"}}
	var vm inventory.VM
	col.devices(&vm, []types.BaseVirtualDevice{atapi}, nil)
	if want := []inventory.MediaDevice{{Kind: "CD/DVD", Type: "Host device", Backing: "/dev/cdrom"}}; !reflect.DeepEqual(vm.Media, want) {
		t.Errorf("ATAPI CD without label: %+v", vm.Media)
	}
}

func TestSnapshots(t *testing.T) {
	if snapshots(nil, nil) != nil {
		t.Error("no snapshot info should give no snapshots")
	}
	created := time.Date(2026, 3, 1, 12, 0, 0, 0, time.FixedZone("x", -7200))
	chain := func(keys ...[]int32) []types.VirtualMachineFileLayoutExDiskLayout {
		var units []types.VirtualMachineFileLayoutExDiskUnit
		for _, k := range keys {
			units = append(units, types.VirtualMachineFileLayoutExDiskUnit{FileKey: k})
		}
		return []types.VirtualMachineFileLayoutExDiskLayout{{Key: 2000, Chain: units}}
	}
	// Files: base disk 1+2, delta 3 (after "before-upgrade"), delta 4
	// (after "after-upgrade", the live one); state 10, memory 11, state 20.
	layout := &types.VirtualMachineFileLayoutEx{
		File: []types.VirtualMachineFileLayoutExFileInfo{
			{Key: 1, Size: 5}, {Key: 2, Size: 5000}, {Key: 3, Size: 300}, {Key: 4, Size: 400},
			{Key: 10, Size: 100}, {Key: 11, Size: 1000}, {Key: 20, Size: 200},
		},
		Disk: chain([]int32{1, 2}, []int32{3}, []int32{4}),
		Snapshot: []types.VirtualMachineFileLayoutExSnapshotLayout{
			{Key: ref("VirtualMachineSnapshot", "snap-1"), DataKey: 10, MemoryKey: 11, Disk: chain([]int32{1, 2})},
			{Key: ref("VirtualMachineSnapshot", "snap-2"), DataKey: 20, MemoryKey: -1, Disk: chain([]int32{1, 2}, []int32{3})},
		},
	}
	info := &types.VirtualMachineSnapshotInfo{
		CurrentSnapshot: refp("VirtualMachineSnapshot", "snap-2"),
		RootSnapshotList: []types.VirtualMachineSnapshotTree{{
			Snapshot: ref("VirtualMachineSnapshot", "snap-1"), Name: "before-upgrade", Description: "pre",
			CreateTime: created, State: types.VirtualMachinePowerStatePoweredOn, Quiesced: true,
			ChildSnapshotList: []types.VirtualMachineSnapshotTree{
				{Snapshot: ref("VirtualMachineSnapshot", "snap-2"), Name: "after-upgrade", CreateTime: created, State: types.VirtualMachinePowerStatePoweredOff},
				{Snapshot: ref("VirtualMachineSnapshot", "snap-3"), Name: "no-layout", CreateTime: created},
			},
		}},
	}
	got := snapshots(info, layout)
	yes, no := true, false // memory saved per the layout; unknown without one
	want := []inventory.Snapshot{
		// State + memory + delta 3, written after it; never the base disk.
		{Name: "before-upgrade", Description: "pre", Created: created.UTC(), Quiesced: true, PowerState: "poweredOn", SizeBytes: 100 + 1000 + 300, Memory: &yes},
		// State + the live delta 4, as it is current.
		{Name: "after-upgrade", Created: created.UTC(), PowerState: "poweredOff", Parent: "before-upgrade", Current: true, SizeBytes: 200 + 400, Memory: &no},
		{Name: "no-layout", Created: created.UTC(), Parent: "before-upgrade"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("snapshots:\n got %+v\nwant %+v", got, want)
	}
	// Reverted to "before-upgrade": it keeps delta 3 (its child froze it)
	// and gets the new live delta 5 too.
	reverted := *layout
	reverted.File = append(slices.Clone(layout.File), types.VirtualMachineFileLayoutExFileInfo{Key: 5, Size: 50})
	reverted.Disk = chain([]int32{1, 2}, []int32{5})
	info.CurrentSnapshot = refp("VirtualMachineSnapshot", "snap-1")
	got = snapshots(info, &reverted)
	if got[0].SizeBytes != 100+1000+300+50 || !got[0].Current || got[1].SizeBytes != 200 || got[1].Current {
		t.Errorf("reverted: %d (current %v), %d (current %v)", got[0].SizeBytes, got[0].Current, got[1].SizeBytes, got[1].Current)
	}
	info.CurrentSnapshot = refp("VirtualMachineSnapshot", "snap-2")
	// A disk added after "after-upgrade" (base 30, 2 TB) is in no
	// snapshot's own layout, so neither snapshot is charged for it.
	added := *layout
	added.File = append(slices.Clone(layout.File), types.VirtualMachineFileLayoutExFileInfo{Key: 30, Size: 2 << 40})
	added.Disk = append(slices.Clone(layout.Disk), types.VirtualMachineFileLayoutExDiskLayout{
		Key: 2001, Chain: []types.VirtualMachineFileLayoutExDiskUnit{{FileKey: []int32{30}}},
	})
	if got := snapshots(info, &added); got[0].SizeBytes != 100+1000+300 || got[1].SizeBytes != 200+400 {
		t.Errorf("disk added after the snapshot: %d, %d", got[0].SizeBytes, got[1].SizeBytes)
	}
	// Without layoutEx (no permission or old host) the tree is still listed.
	if got := snapshots(info, nil); len(got) != 3 || got[1].SizeBytes != 0 || !got[1].Current {
		t.Errorf("without layout: %+v", got)
	}
}

func TestHostConversion(t *testing.T) {
	col := newTestCollector()
	boot := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	vmk1 := types.HostVirtualNic{Device: "vmk1", Spec: types.HostVirtualNicSpec{
		Mac: "00:50:56:01", Mtu: 9000, DistributedVirtualPort: &types.DistributedVirtualSwitchPortConnection{PortgroupKey: "dvportgroup-10"},
		Ip: &types.HostIpConfig{IpAddress: "10.1.0.11", SubnetMask: "255.255.255.0"},
	}}
	hs := &mo.HostSystem{
		ManagedEntity: mo.ManagedEntity{ExtensibleManagedObject: mo.ExtensibleManagedObject{Self: ref("HostSystem", "host-1")}, Name: "esx01"},
		Runtime: types.HostRuntimeInfo{
			ConnectionState: types.HostSystemConnectionStateConnected, PowerState: types.HostSystemPowerStatePoweredOn,
			InMaintenanceMode: true, BootTime: &boot,
		},
		Vm: []types.ManagedObjectReference{ref("VirtualMachine", "vm-1"), ref("VirtualMachine", "vm-2")},
		Summary: types.HostListSummary{
			Hardware: &types.HostHardwareSummary{
				Vendor: "Dell", Model: "R750", CpuModel: "Xeon", NumCpuPkgs: 2, NumCpuCores: 32, NumCpuThreads: 64, CpuMhz: 2800, MemorySize: 512 << 30,
			},
			Config:     types.HostConfigSummary{Product: &types.AboutInfo{Version: "8.0.3", Build: "24022510", FullName: "VMware ESXi 8.0.3"}},
			QuickStats: types.HostListSummaryQuickStats{OverallCpuUsage: 1200, OverallMemoryUsage: 65536},
		},
		Hardware: &types.HostHardwareInfo{
			SystemInfo: types.HostSystemInfo{SerialNumber: "SN123"},
			BiosInfo:   &types.HostBIOSInfo{BiosVersion: "1.2.3", ReleaseDate: &boot},
		},
		Config: &types.HostConfigInfo{
			DateTimeInfo: &types.HostDateTimeInfo{NtpConfig: &types.HostNtpConfig{Server: []string{"ntp1", "ntp2"}}},
			Network: &types.HostNetworkInfo{
				DnsConfig: &types.HostDnsConfig{Address: []string{"10.0.0.53"}},
				Pnic: []types.PhysicalNic{
					{Key: "key-vmnic0", Device: "vmnic0", Driver: "ixgben", Mac: "aa:00", LinkSpeed: &types.PhysicalNicLinkInfo{SpeedMb: 25000, Duplex: true}},
					{Key: "key-vmnic1", Device: "vmnic1", Driver: "ixgben", Mac: "aa:01"},
				},
				Vswitch: []types.HostVirtualSwitch{{
					Name: "vSwitch0", NumPorts: 128, Mtu: 1500, Pnic: []string{"key-vmnic0", "key-missing"},
					Spec: types.HostVirtualSwitchSpec{Policy: &types.HostNetworkPolicy{Security: &types.HostNetworkSecurityPolicy{
						AllowPromiscuous: types.NewBool(true), MacChanges: types.NewBool(false), ForgedTransmits: types.NewBool(true),
					}}},
				}},
				ProxySwitch: []types.HostProxySwitch{{DvsName: "DSwitch", Pnic: []string{"key-vmnic1"}}},
				Portgroup: []types.HostPortGroup{{
					Spec:           types.HostPortGroupSpec{Name: "Mgmt", VswitchName: "vSwitch0", VlanId: 10},
					ComputedPolicy: types.HostNetworkPolicy{NicTeaming: &types.HostNicTeamingPolicy{NicOrder: &types.HostNicOrderPolicy{ActiveNic: []string{"vmnic0"}}}},
				}},
				Vnic: []types.HostVirtualNic{
					{Device: "vmk0", Portgroup: "Mgmt", Key: "key-vim.host.VirtualNic-vmk0", Spec: types.HostVirtualNicSpec{Mac: "00:50:56:00", Mtu: 1500}},
					vmk1,
				},
			},
			VirtualNicManagerInfo: &types.HostVirtualNicManagerInfo{NetConfig: []types.VirtualNicManagerNetConfig{
				{NicType: "management", SelectedVnic: []string{"management.key-vim.host.VirtualNic-vmk0"}, CandidateVnic: []types.HostVirtualNic{{Device: "vmk0", Key: "key-vim.host.VirtualNic-vmk0"}}},
				{NicType: "vmotion", SelectedVnic: []string{"key-vmk1"}, CandidateVnic: []types.HostVirtualNic{{Device: "vmk1", Key: "key-vmk1"}}},
				{NicType: "futureService", SelectedVnic: []string{"key-vmk1"}, CandidateVnic: []types.HostVirtualNic{{Device: "vmk1", Key: "key-vmk1"}}},
			}},
			StorageDevice: &types.HostStorageDeviceInfo{
				HostBusAdapter: []types.BaseHostHostBusAdapter{
					&types.HostFibreChannelHba{HostHostBusAdapter: types.HostHostBusAdapter{Device: "vmhba1", Model: "QLogic", Driver: "qlnativefc", Status: "online"}, PortWorldWideName: 0x2100_0024_ff3a_1101},
					&types.HostFibreChannelOverEthernetHba{HostFibreChannelHba: types.HostFibreChannelHba{HostHostBusAdapter: types.HostHostBusAdapter{Device: "vmhba2"}, PortWorldWideName: 1}},
					&types.HostInternetScsiHba{HostHostBusAdapter: types.HostHostBusAdapter{Device: "vmhba64"}, IScsiName: "iqn.1998-01.com.vmware:esx01"},
					&types.HostSerialAttachedHba{HostHostBusAdapter: types.HostHostBusAdapter{Device: "vmhba3"}, NodeWorldWideName: "5000c500"},
					&types.HostBlockHba{HostHostBusAdapter: types.HostHostBusAdapter{Device: "vmhba4"}},
					&types.HostParallelScsiHba{HostHostBusAdapter: types.HostHostBusAdapter{Device: "vmhba5"}},
					&types.HostPcieHba{HostHostBusAdapter: types.HostHostBusAdapter{Device: "vmhba6"}},
					&types.HostTcpHba{HostHostBusAdapter: types.HostHostBusAdapter{Device: "vmhba7"}},
					&types.HostRdmaHba{HostHostBusAdapter: types.HostHostBusAdapter{Device: "vmhba8"}},
					&types.HostHostBusAdapter{Device: "vmhba9"},
				},
				ScsiLun: []types.BaseScsiLun{
					&types.HostScsiDisk{ScsiLun: types.ScsiLun{Key: "lun-a", CanonicalName: "naa.600a"}},
					&types.HostScsiDisk{ScsiLun: types.ScsiLun{Key: "lun-boot", CanonicalName: "mpx.vmhba0:C0:T0:L0"}},
				},
				MultipathInfo: &types.HostMultipathInfo{Lun: []types.HostMultipathInfoLogicalUnit{
					{Lun: "lun-a", Policy: &types.HostMultipathInfoLogicalUnitPolicy{Policy: "VMW_PSP_RR"},
						Path: []types.HostMultipathInfoPath{{State: "active"}, {State: "active"}, {State: "dead"}, {State: "standby"}}},
					{Lun: "lun-boot", Path: []types.HostMultipathInfoPath{{State: "active"}}},
				}},
			},
		},
	}
	h := col.host(hs)

	if h.Name != "esx01" || h.Cluster != "Prod" || h.ConnectionState != "connected" || h.PowerState != "poweredOn" || !h.InMaintenance ||
		!h.BootTime.Equal(boot) || h.VMCount != 2 || h.CPUUsageMHz != 1200 || h.MemUsageMB != 65536 {
		t.Errorf("runtime: %+v", h)
	}
	if h.Vendor != "Dell" || h.Model != "R750" || h.CPUModel != "Xeon" || h.CPUSockets != 2 || h.CPUCores != 32 || h.CPUThreads != 64 ||
		h.CPUMHz != 2800 || h.MemoryBytes != 512<<30 || h.Version != "8.0.3" || h.Build != "24022510" || h.FullName != "VMware ESXi 8.0.3" ||
		h.Serial != "SN123" || h.BIOSVersion != "1.2.3" || !h.BIOSDate.Equal(boot) {
		t.Errorf("hardware: %+v", h)
	}
	if !reflect.DeepEqual(h.NTPServers, []string{"ntp1", "ntp2"}) || !reflect.DeepEqual(h.DNSServers, []string{"10.0.0.53"}) {
		t.Errorf("ntp %v dns %v", h.NTPServers, h.DNSServers)
	}
	wantSw := []inventory.VSwitch{{Name: "vSwitch0", Ports: 128, MTU: 1500, Uplinks: []string{"vmnic0", "key-missing"}, Promiscuous: true, ForgedTransmits: true}}
	if !reflect.DeepEqual(h.VSwitches, wantSw) {
		t.Errorf("vswitches %+v", h.VSwitches)
	}
	wantNICs := []inventory.HostNIC{
		{Device: "vmnic0", Driver: "ixgben", MAC: "aa:00", Switch: "vSwitch0", SpeedMbps: 25000, Duplex: true},
		{Device: "vmnic1", Driver: "ixgben", MAC: "aa:01", Switch: "DSwitch"},
	}
	if !reflect.DeepEqual(h.NICs, wantNICs) {
		t.Errorf("NICs %+v", h.NICs)
	}
	if want := []inventory.PortGroup{{Name: "Mgmt", Switch: "vSwitch0", VLAN: 10, ActiveUplinks: []string{"vmnic0"}}}; !reflect.DeepEqual(h.PortGroups, want) {
		t.Errorf("port groups %+v", h.PortGroups)
	}
	wantVmk := []inventory.VMKernel{
		{Device: "vmk0", PortGroup: "Mgmt", MAC: "00:50:56:00", MTU: 1500, Services: []string{"Management"}},
		{Device: "vmk1", PortGroup: "dvpg-web", MAC: "00:50:56:01", MTU: 9000, IP: "10.1.0.11", Netmask: "255.255.255.0", Services: []string{"vMotion", "futureService"}},
	}
	if !reflect.DeepEqual(h.VMKernels, wantVmk) {
		t.Errorf("vmkernels:\n got %+v\nwant %+v", h.VMKernels, wantVmk)
	}
	wantHBA := []inventory.HBA{
		{Device: "vmhba1", Type: "Fibre Channel", Model: "QLogic", Driver: "qlnativefc", Status: "online", WWN: "21:00:00:24:ff:3a:11:01"},
		{Device: "vmhba2", Type: "FCoE", WWN: "00:00:00:00:00:00:00:01"},
		{Device: "vmhba64", Type: "iSCSI", WWN: "iqn.1998-01.com.vmware:esx01"},
		{Device: "vmhba3", Type: "SAS", WWN: "5000c500"},
		{Device: "vmhba4", Type: "Block"}, {Device: "vmhba5", Type: "SCSI"}, {Device: "vmhba6", Type: "PCIe"},
		{Device: "vmhba7", Type: "NVMe/TCP"}, {Device: "vmhba8", Type: "RDMA"}, {Device: "vmhba9", Type: "Other"},
	}
	if !reflect.DeepEqual(h.HBAs, wantHBA) {
		t.Errorf("HBAs:\n got %+v\nwant %+v", h.HBAs, wantHBA)
	}
	// Only LUNs backing a datastore are listed; the boot disk is left out.
	if want := []inventory.Multipath{{Datastore: "ds-san", LUN: "naa.600a", Policy: "VMW_PSP_RR", Paths: 4, Active: 2, Dead: 1}}; !reflect.DeepEqual(h.Multipaths, want) {
		t.Errorf("multipaths %+v", h.Multipaths)
	}

	// A disconnected host has no config: only the summary is kept.
	hs.Config = nil
	if h := col.host(hs); h.Name != "esx01" || h.Version != "8.0.3" || h.VSwitches != nil || h.HBAs != nil {
		t.Errorf("disconnected host: %+v", h)
	}
	if col.multipaths(&types.HostStorageDeviceInfo{}) != nil {
		t.Error("no multipath info should give no multipaths")
	}
}

func TestSmallHelpers(t *testing.T) {
	for in, want := range map[string]string{"[ds1] a/b.vmdk": "ds1", "ds1 a.vmdk": "", "[ds1 a.vmdk": "", "": ""} {
		if got := dsFromPath(in); got != want {
			t.Errorf("dsFromPath(%q) = %q, want %q", in, got, want)
		}
	}
	if shares(nil) != "" || shares(&types.SharesInfo{Level: types.SharesLevelLow}) != "low" ||
		shares(&types.SharesInfo{Level: types.SharesLevelCustom, Shares: 42}) != "custom (42)" {
		t.Error("shares")
	}
	if limit(nil) != -1 || limit(types.NewInt64(7)) != 7 {
		t.Error("limit")
	}
	if serviceName("vsan") != "vSAN" || serviceName("newThing") != "newThing" {
		t.Error("serviceName")
	}
	if newTestCollector().name(nil) != "" {
		t.Error("name(nil)")
	}
	if cmpOr(nil, nil) != nil {
		t.Error("cmpOr of nils")
	}
	e1, e2 := errors.New("1"), errors.New("2")
	if !errors.Is(cmpOr(nil, e1, e2), e1) {
		t.Error("cmpOr should return the first error")
	}
	if got := skipReason(soap.WrapVimFault(&types.NoPermission{}), ""); !strings.Contains(got, "does not have permission") {
		t.Errorf("reason without privilege = %q", got)
	}
	vlans := map[types.BaseVmwareDistributedVirtualSwitchVlanSpec]string{
		&types.VmwareDistributedVirtualSwitchVlanIdSpec{VlanId: 20}:                                                                  "20",
		&types.VmwareDistributedVirtualSwitchTrunkVlanSpec{VlanId: []types.NumericRange{{Start: 5, End: 5}, {Start: 100, End: 200}}}: "Trunk 5,100-200",
		&types.VmwareDistributedVirtualSwitchPvlanSpec{PvlanId: 301}:                                                                 "PVLAN 301",
		nil: "",
	}
	for in, want := range vlans {
		if got := vlanString(in); got != want {
			t.Errorf("vlanString(%T) = %q, want %q", in, got, want)
		}
	}
	for name, info := range map[string]types.BaseFileInfo{
		"web.vmx": &types.VmConfigFileInfo{}, "web-Snapshot1.vmsn": &types.VmSnapshotFileInfo{}, "web.nvram": &types.VmNvramFileInfo{},
		"vmware.log": &types.VmLogFileInfo{}, "a.iso": &types.IsoImageFileInfo{}, "a.flp": &types.FloppyImageFileInfo{},
	} {
		typ := fileType(info, name)
		if typ == "" || typ == "Other" {
			t.Errorf("fileType(%s) = %q", name, typ)
		}
		if want := map[string]string{"web.vmx": "VM not in inventory"}[name]; orphanReason(typ) != want {
			t.Errorf("orphanReason(%q) = %q, want %q", typ, orphanReason(typ), want)
		}
	}
	if !(dsBrowse{kind: "VMFS"}).orphanCheckable() || (dsBrowse{kind: "vsan"}).orphanCheckable() || (dsBrowse{kind: "VVOL"}).orphanCheckable() {
		t.Error("orphanCheckable")
	}
	if !slices.Equal((&FileScan{}).Views(), fileViews) {
		t.Error("Views")
	}
}
