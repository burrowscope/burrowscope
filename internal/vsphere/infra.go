// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

package vsphere

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"

	"github.com/burrowscope/burrowscope/inventory"
)

func (col *collector) collectClusters(ctx context.Context) error {
	var cls []mo.ClusterComputeResource
	if err := col.v.Retrieve(ctx, []string{"ClusterComputeResource"}, []string{"name", "configurationEx", "summary"}, &cls); err != nil {
		return err
	}
	for _, cl := range cls {
		c := inventory.Cluster{Name: cl.Name, MoRef: cl.Self.Value}
		if ce, ok := cl.ConfigurationEx.(*types.ClusterConfigInfoEx); ok {
			c.HAEnabled = deref(ce.DasConfig.Enabled)
			c.AdmissionCtrl = deref(ce.DasConfig.AdmissionControlEnabled)
			c.DRSEnabled = deref(ce.DrsConfig.Enabled)
			c.DRSBehavior = string(ce.DrsConfig.DefaultVmBehavior)
		}
		if s, ok := cl.Summary.(*types.ClusterComputeResourceSummary); ok {
			c.EVCMode = s.CurrentEVCModeKey
			c.Hosts = int(s.NumHosts)
			c.EffectiveHosts = int(s.NumEffectiveHosts)
			c.TotalCPUMHz = int64(s.TotalCpu)
			c.TotalMemBytes = s.TotalMemory
			c.CPUCores = int(s.NumCpuCores)
		}
		col.inv.Clusters = append(col.inv.Clusters, c)
	}
	return nil
}

var dsTypes = map[string]string{"NFS": "NFS 3", "NFS41": "NFS 4.1", "vsan": "vSAN", "VVOL": "vVols", "PMEM": "PMem"}

func (col *collector) collectDatastores(ctx context.Context) error {
	var dss []mo.Datastore
	if err := col.v.Retrieve(ctx, []string{"Datastore"}, []string{"name", "summary", "info", "host", "vm", "browser"}, &dss); err != nil {
		return err
	}
	for _, ds := range dss {
		d := inventory.Datastore{
			Name: ds.Name, MoRef: ds.Self.Value, Type: ds.Summary.Type, URL: ds.Summary.Url,
			CapacityBytes: ds.Summary.Capacity, FreeBytes: ds.Summary.FreeSpace, UncommittedBytes: ds.Summary.Uncommitted,
			Accessible: ds.Summary.Accessible, MaintenanceMode: ds.Summary.MaintenanceMode, VMCount: len(ds.Vm),
		}
		if t, ok := dsTypes[d.Type]; ok {
			d.Type = t
		}
		if info, ok := ds.Info.(*types.VmfsDatastoreInfo); ok && info.Vmfs != nil {
			d.Type = fmt.Sprintf("VMFS %d", info.Vmfs.MajorVersion)
			for _, ext := range info.Vmfs.Extent {
				d.Extents = append(d.Extents, ext.DiskName)
				col.lunDS[ext.DiskName] = ds.Name
			}
		}
		for _, m := range ds.Host {
			d.Hosts = append(d.Hosts, col.name(&m.Key))
		}
		slices.Sort(d.Hosts)
		col.dsNames[ds.Self.Value] = ds.Name
		if ds.Summary.Accessible {
			col.browse = append(col.browse, dsBrowse{name: ds.Name, kind: ds.Summary.Type, browser: ds.Browser})
		}
		col.inv.Datastores = append(col.inv.Datastores, d)
	}
	return nil
}

func (col *collector) collectDVS(ctx context.Context) error {
	var sws []mo.DistributedVirtualSwitch
	if err := col.v.Retrieve(ctx, []string{"DistributedVirtualSwitch"}, []string{"name", "config"}, &sws); err != nil {
		return err
	}
	for _, sw := range sws {
		col.dvsNames[sw.Self.Value] = sw.Name
		d := inventory.DVSwitch{Name: sw.Name}
		if sw.Config != nil {
			cfg := sw.Config.GetDVSConfigInfo()
			d.Version, d.Vendor = cfg.ProductInfo.Version, cfg.ProductInfo.Vendor
			d.Hosts = len(cfg.Host)
			d.Ports = int(cfg.NumPorts)
			d.NIOC = cfg.NetworkResourceManagementEnabled
			if up, ok := cfg.UplinkPortPolicy.(*types.DVSNameArrayUplinkPortPolicy); ok {
				d.Uplinks = len(up.UplinkPortName)
			}
		}
		if vc, ok := sw.Config.(*types.VMwareDVSConfigInfo); ok {
			d.MTU = int(vc.MaxMtu)
		}
		col.inv.DVSwitches = append(col.inv.DVSwitches, d)
	}
	return nil
}

var teaming = map[string]string{
	"loadbalance_srcid":     "Route based on originating virtual port",
	"loadbalance_srcmac":    "Route based on source MAC hash",
	"loadbalance_ip":        "Route based on IP hash",
	"loadbalance_loadbased": "Route based on physical NIC load",
	"failover_explicit":     "Use explicit failover order",
}

var binding = map[string]string{"earlyBinding": "Static", "lateBinding": "Dynamic", "ephemeral": "Ephemeral"}

func (col *collector) collectDVPortGroups(ctx context.Context) error {
	var pgs []mo.DistributedVirtualPortgroup
	if err := col.v.Retrieve(ctx, []string{"DistributedVirtualPortgroup"}, []string{"name", "key", "config"}, &pgs); err != nil {
		return err
	}
	perSwitch := map[string]int{}
	for _, pg := range pgs {
		col.dvpgName[pg.Key] = pg.Name
		cfg := pg.Config
		if deref(cfg.Uplink) {
			continue
		}
		p := inventory.DVPortGroup{Name: pg.Name, Ports: int(cfg.NumPorts), Binding: binding[cfg.Type]}
		if cfg.DistributedVirtualSwitch != nil {
			p.Switch = col.dvsNames[cfg.DistributedVirtualSwitch.Value]
		}
		if set, ok := cfg.DefaultPortConfig.(*types.VMwareDVSPortSetting); ok {
			p.VLAN = vlanString(set.Vlan)
			if set.UplinkTeamingPolicy != nil && set.UplinkTeamingPolicy.Policy != nil {
				p.Teaming = teaming[set.UplinkTeamingPolicy.Policy.Value]
			}
		}
		perSwitch[p.Switch]++
		col.inv.DVPortGroups = append(col.inv.DVPortGroups, p)
	}
	for i := range col.inv.DVSwitches {
		col.inv.DVSwitches[i].PortGroups = perSwitch[col.inv.DVSwitches[i].Name]
	}
	return nil
}

func vlanString(v types.BaseVmwareDistributedVirtualSwitchVlanSpec) string {
	switch s := v.(type) {
	case *types.VmwareDistributedVirtualSwitchVlanIdSpec:
		return fmt.Sprint(s.VlanId)
	case *types.VmwareDistributedVirtualSwitchTrunkVlanSpec:
		var parts []string
		for _, r := range s.VlanId {
			if r.Start == r.End {
				parts = append(parts, fmt.Sprint(r.Start))
			} else {
				parts = append(parts, fmt.Sprintf("%d-%d", r.Start, r.End))
			}
		}
		return "Trunk " + strings.Join(parts, ",")
	case *types.VmwareDistributedVirtualSwitchPvlanSpec:
		return fmt.Sprintf("PVLAN %d", s.PvlanId)
	}
	return ""
}

func (col *collector) collectPools(ctx context.Context) error {
	var rps []mo.ResourcePool
	if err := col.v.Retrieve(ctx, []string{"ResourcePool"}, []string{"name", "config", "parent", "owner", "vm"}, &rps); err != nil {
		return err
	}
	byRef := map[string]*mo.ResourcePool{}
	for i := range rps {
		byRef[rps[i].Self.Value] = &rps[i]
	}
	path := func(rp *mo.ResourcePool) string {
		owner := col.name(&rp.Owner)
		var names []string
		for depth := 0; rp != nil && depth < 64; depth++ {
			if isRootPool(rp) {
				if len(names) == 0 {
					names = append(names, rp.Name) // the hidden root pool, "Resources"
				}
				break
			}
			names = append(names, rp.Name)
			rp = byRef[rp.Parent.Value]
		}
		slices.Reverse(names)
		return owner + "/" + strings.Join(names, "/")
	}
	for i := range rps {
		rp := &rps[i]
		p := path(rp)
		col.pools[rp.Self.Value] = p
		if isRootPool(rp) {
			continue // every cluster has one; it is not interesting on its own
		}
		cpu, mem := rp.Config.CpuAllocation, rp.Config.MemoryAllocation
		col.inv.ResourcePools = append(col.inv.ResourcePools, inventory.ResourcePool{
			Name: rp.Name, Path: p, Cluster: col.name(&rp.Owner),
			CPUShares: shares(cpu.Shares), MemShares: shares(mem.Shares),
			CPUReservationMHz: deref(cpu.Reservation), CPULimitMHz: limit(cpu.Limit), CPUExpandable: deref(cpu.ExpandableReservation),
			MemReservationMB: deref(mem.Reservation), MemLimitMB: limit(mem.Limit), MemExpandable: deref(mem.ExpandableReservation),
			VMs: len(rp.Vm),
		})
	}
	return nil
}

func isRootPool(rp *mo.ResourcePool) bool {
	return rp.Parent == nil || rp.Parent.Type != "ResourcePool" && rp.Parent.Type != "VirtualApp"
}
