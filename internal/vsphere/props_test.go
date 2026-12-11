// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package vsphere

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/simulator"
	"github.com/vmware/govmomi/view"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"

	"github.com/burrowscope/burrowscope/inventory"
)

// The lists in use (vmProps and hostProps), kept as tests change those.
var narrowVMProps, narrowHostProps = vmProps, hostProps

// What VMs and hosts were read with before only the parts used were: the
// whole config, runtime, guest and summary.
var (
	wholeVMProps = []string{
		"name", "parent", "resourcePool", "config", "runtime", "guest",
		"summary.quickStats", "summary.storage", "summary.config.vmPathName", "snapshot", "layoutEx",
	}
	wholeHostProps = []string{
		"name", "summary", "runtime", "vm",
		"hardware.systemInfo", "hardware.biosInfo",
		"config.network", "config.storageDevice", "config.virtualNicManagerInfo", "config.dateTimeInfo",
	}
)

// richSim is vcsim with more VMs than a small page, a snapshot, settings
// vcsim leaves empty, and an inaccessible VM with no config. Its VMs carry
// what real ones do and BurrowScope doesn't use: advanced settings
// (extraConfig) and feature requirements, a few hundred of each.
func richSim(t *testing.T) *Session {
	t.Helper()
	model, srv := startSim(t, func(m *simulator.Model) { m.Pool, m.App, m.Datastore, m.Machine = 1, 1, 2, 4 }, func(model *simulator.Model) {
		vms := model.Map().All("VirtualMachine")
		for i, o := range vms {
			vm := o.(*simulator.VirtualMachine)
			for j := range 200 {
				vm.Config.ExtraConfig = append(vm.Config.ExtraConfig, &types.OptionValue{Key: fmt.Sprintf("guestinfo.setting%d", j), Value: "some value of a real VM"})
				vm.Runtime.FeatureRequirement = append(vm.Runtime.FeatureRequirement, types.VirtualMachineFeatureRequirement{Key: fmt.Sprintf("cpuid.feature%d", j), FeatureName: "cpuid.feature", Value: "Bool:Min:1"})
			}
			switch i {
			case 0:
				vm.Config.Annotation = "owner: team-a"
				vm.Config.CpuAllocation = &types.ResourceAllocationInfo{Reservation: types.NewInt64(500), Limit: types.NewInt64(2000), Shares: &types.SharesInfo{Level: types.SharesLevelCustom, Shares: 3000}}
				vm.Config.ChangeTrackingEnabled = types.NewBool(true)
				vm.Config.Tools = &types.ToolsConfigInfo{ToolsUpgradePolicy: "upgradeAtPowerCycle"}
			case 1:
				vm.Summary.Config.VmPathName = vm.Config.Files.VmPathName
				vm.Config = nil
				vm.Runtime.ConnectionState = types.VirtualMachineConnectionStateInaccessible
			}
		}
	})
	s := connectSim(t, srv)
	var ref types.ManagedObjectReference
	for _, o := range model.Map().All("VirtualMachine") {
		if o.(*simulator.VirtualMachine).Config != nil {
			ref = o.Reference()
		}
	}
	vm := object.NewVirtualMachine(s.client.Client, ref)
	task, err := vm.CreateSnapshot(context.Background(), "before patch", "desc", false, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s
}

// Reading only the properties used, a page at a time, gives the same
// inventory as reading whole objects all at once.
func TestNarrowPagedReadMatchesWholeObjects(t *testing.T) {
	s := richSim(t)
	defer func(vp, hp []string, ps int32) { vmProps, hostProps, pageSize = vp, hp, ps }(vmProps, hostProps, pageSize)
	collect := func() *inventory.Inventory {
		inv, _, err := s.Collect(context.Background(), discardLog)
		if err != nil {
			t.Fatal(err)
		}
		inv.Source.CollectedAt, inv.Source.Duration = time.Time{}, 0
		return inv
	}
	vmProps, hostProps, pageSize = wholeVMProps, wholeHostProps, 0 // 0: all in one answer
	want := collect()
	vmProps, hostProps, pageSize = narrowVMProps, narrowHostProps, 3
	got := collect()

	if len(want.VMs) <= 3 || len(want.Hosts) <= 3 {
		t.Fatalf("too few objects to read in pages: %d VMs, %d hosts", len(want.VMs), len(want.Hosts))
	}
	var snap, lost, custom bool
	for _, vm := range want.VMs {
		snap = snap || len(vm.Snapshots) > 0
		lost = lost || vm.Connection == "inaccessible" && vm.VMXPath != "" && vm.UUID == ""
		custom = custom || vm.CPUShares == "custom (3000)" && vm.Annotation != "" && vm.CBTEnabled
	}
	if !snap || !lost || !custom {
		t.Fatalf("model lacks a snapshot (%v), a VM without config (%v) or custom settings (%v)", snap, lost, custom)
	}
	for i := range want.VMs {
		if i < len(got.VMs) && !reflect.DeepEqual(got.VMs[i], want.VMs[i]) {
			t.Errorf("VM %s:\n got %+v\nwant %+v", want.VMs[i].Name, got.VMs[i], want.VMs[i])
		}
	}
	for i := range want.Hosts {
		if i < len(got.Hosts) && !reflect.DeepEqual(got.Hosts[i], want.Hosts[i]) {
			t.Errorf("host %s:\n got %+v\nwant %+v", want.Hosts[i].Name, got.Hosts[i], want.Hosts[i])
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Error("inventories differ")
	}
}

// Only the parts used are read: far less than whole objects.
func TestPropsAreNarrow(t *testing.T) {
	s := richSim(t)
	c := s.client.Client
	v, err := view.NewManager(c).CreateContainerView(context.Background(), c.ServiceContent.RootFolder, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	size := func(kind string, props []string, dst any) int {
		if err := v.Retrieve(context.Background(), []string{kind}, props, dst); err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(dst)
		if err != nil {
			t.Fatal(err)
		}
		return len(b)
	}
	if whole, narrow := size("VirtualMachine", wholeVMProps, &[]types.ObjectContent{}), size("VirtualMachine", vmProps, &[]types.ObjectContent{}); narrow*3 > whole {
		t.Errorf("VMs: %d bytes read, %d for whole objects", narrow, whole)
	}
	if whole, narrow := size("HostSystem", wholeHostProps, &[]types.ObjectContent{}), size("HostSystem", hostProps, &[]types.ObjectContent{}); narrow*3 > whole {
		t.Errorf("hosts: %d bytes read, %d for whole objects", narrow, whole)
	}
}

// Objects are converted a page at a time, every one of them once.
func TestRetrievePagesReadsInPages(t *testing.T) {
	s := richSim(t)
	defer func(ps int32) { pageSize = ps }(pageSize)
	pageSize = 3
	c := s.client.Client
	v, err := view.NewManager(c).CreateContainerView(context.Background(), c.ServiceContent.RootFolder, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	var all []mo.VirtualMachine
	if err := v.Retrieve(context.Background(), []string{"VirtualMachine"}, []string{"name"}, &all); err != nil {
		t.Fatal(err)
	}
	var pages, seen int
	names := map[string]bool{}
	err = retrievePages(context.Background(), v, "VirtualMachine", []string{"name"}, func(page []mo.VirtualMachine) {
		pages++
		if len(page) > 3 {
			t.Errorf("page of %d", len(page))
		}
		for _, vm := range page {
			seen++
			names[vm.Name] = true
		}
	})
	if err != nil || seen != len(all) || len(names) != len(all) || pages < (len(all)+2)/3 {
		t.Errorf("%d VMs in %d pages (%d distinct), want %d: %v", seen, pages, len(names), len(all), err)
	}
}
