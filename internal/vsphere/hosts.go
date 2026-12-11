// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package vsphere

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strings"

	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"

	"github.com/burrowscope/burrowscope/inventory"
)

// hostProps are the properties a host is read with: only the parts host()
// uses. The whole config.storageDevice (SCSI topology, plug-store
// topology, ...) and runtime (sensor readings) are large on hosts with
// many LUNs.
var hostProps = []string{
	"name", "vm",
	"summary.hardware", "summary.quickStats.overallCpuUsage", "summary.quickStats.overallMemoryUsage", "summary.config.product",
	"runtime.connectionState", "runtime.powerState", "runtime.inMaintenanceMode", "runtime.bootTime",
	"hardware.systemInfo", "hardware.biosInfo",
	"config.network.pnic", "config.network.vswitch", "config.network.proxySwitch", "config.network.portgroup",
	"config.network.vnic", "config.network.dnsConfig",
	"config.storageDevice.hostBusAdapter", "config.storageDevice.scsiLun", "config.storageDevice.multipathInfo",
	"config.virtualNicManagerInfo", "config.dateTimeInfo.ntpConfig",
}

func (col *collector) collectHosts(ctx context.Context) error {
	return retrievePages(ctx, col.v, "HostSystem", hostProps, func(hosts []mo.HostSystem) {
		for i := range hosts {
			col.inv.Hosts = append(col.inv.Hosts, col.host(&hosts[i]))
		}
	})
}

func (col *collector) host(hs *mo.HostSystem) inventory.Host {
	h := inventory.Host{
		Name: hs.Name, MoRef: hs.Self.Value, Cluster: col.clusters[hs.Self.Value], ClusterMoRef: col.clusterRefs[hs.Self.Value],
		ConnectionState: string(hs.Runtime.ConnectionState), PowerState: string(hs.Runtime.PowerState),
		InMaintenance: hs.Runtime.InMaintenanceMode, BootTime: derefTime(hs.Runtime.BootTime), VMCount: len(hs.Vm),
		CPUUsageMHz: int64(hs.Summary.QuickStats.OverallCpuUsage), MemUsageMB: int64(hs.Summary.QuickStats.OverallMemoryUsage),
	}
	if hw := hs.Summary.Hardware; hw != nil {
		h.Vendor, h.Model, h.CPUModel = hw.Vendor, hw.Model, hw.CpuModel
		h.CPUSockets, h.CPUCores, h.CPUThreads = int(hw.NumCpuPkgs), int(hw.NumCpuCores), int(hw.NumCpuThreads)
		h.CPUMHz, h.MemoryBytes = int64(hw.CpuMhz), hw.MemorySize
	}
	if p := hs.Summary.Config.Product; p != nil {
		h.Version, h.Build, h.FullName = p.Version, p.Build, p.FullName
	}
	if hs.Hardware != nil {
		h.Serial = hs.Hardware.SystemInfo.SerialNumber
		if b := hs.Hardware.BiosInfo; b != nil {
			h.BIOSVersion, h.BIOSDate = b.BiosVersion, derefTime(b.ReleaseDate)
		}
	}
	cfg := hs.Config
	if cfg == nil { // disconnected hosts have no config
		return h
	}
	if dt := cfg.DateTimeInfo; dt != nil && dt.NtpConfig != nil {
		h.NTPServers = dt.NtpConfig.Server
	}
	if n := cfg.Network; n != nil {
		if n.DnsConfig != nil {
			h.DNSServers = n.DnsConfig.GetHostDnsConfig().Address
		}
		col.hostNetwork(&h, n, cfg.VirtualNicManagerInfo)
	}
	if sd := cfg.StorageDevice; sd != nil {
		h.HBAs = hbas(sd.HostBusAdapter)
		h.Multipaths = col.multipaths(sd)
	}
	return h
}

func (col *collector) hostNetwork(h *inventory.Host, n *types.HostNetworkInfo, vnm *types.HostVirtualNicManagerInfo) {
	pnicDevice := map[string]string{} // pnic key -> vmnicN
	for _, p := range n.Pnic {
		pnicDevice[p.Key] = p.Device
	}
	devices := func(keys []string) []string {
		out := make([]string, 0, len(keys))
		for _, k := range keys {
			if d, ok := pnicDevice[k]; ok {
				out = append(out, d)
			} else {
				out = append(out, k)
			}
		}
		return out
	}

	pnicSwitch := map[string]string{}
	for _, vs := range n.Vswitch {
		for _, k := range vs.Pnic {
			pnicSwitch[k] = vs.Name
		}
		s := inventory.VSwitch{Name: vs.Name, Ports: int(vs.NumPorts), MTU: int(vs.Mtu), Uplinks: devices(vs.Pnic)}
		if pol := vs.Spec.Policy; pol != nil && pol.Security != nil {
			s.Promiscuous = deref(pol.Security.AllowPromiscuous)
			s.MACChanges = deref(pol.Security.MacChanges)
			s.ForgedTransmits = deref(pol.Security.ForgedTransmits)
		}
		h.VSwitches = append(h.VSwitches, s)
	}
	for _, ps := range n.ProxySwitch {
		for _, k := range ps.Pnic {
			pnicSwitch[k] = ps.DvsName
		}
	}
	for _, p := range n.Pnic {
		nic := inventory.HostNIC{Device: p.Device, Driver: p.Driver, MAC: p.Mac, Switch: pnicSwitch[p.Key]}
		if p.LinkSpeed != nil {
			nic.SpeedMbps, nic.Duplex = int(p.LinkSpeed.SpeedMb), p.LinkSpeed.Duplex
		}
		h.NICs = append(h.NICs, nic)
	}
	for _, pg := range n.Portgroup {
		p := inventory.PortGroup{Name: pg.Spec.Name, Switch: pg.Spec.VswitchName, VLAN: int(pg.Spec.VlanId)}
		if t := pg.ComputedPolicy.NicTeaming; t != nil && t.NicOrder != nil {
			p.ActiveUplinks = t.NicOrder.ActiveNic
		}
		h.PortGroups = append(h.PortGroups, p)
	}

	services := map[string][]string{} // vmk device -> services
	if vnm != nil {
		for _, nc := range vnm.NetConfig {
			for _, sel := range nc.SelectedVnic {
				for _, cand := range nc.CandidateVnic {
					if cand.Key == sel || strings.HasSuffix(sel, "."+cand.Key) {
						services[cand.Device] = append(services[cand.Device], serviceName(nc.NicType))
					}
				}
			}
		}
	}
	for _, v := range n.Vnic {
		k := inventory.VMKernel{Device: v.Device, PortGroup: v.Portgroup, MAC: v.Spec.Mac, MTU: int(v.Spec.Mtu), Services: services[v.Device]}
		if k.PortGroup == "" && v.Spec.DistributedVirtualPort != nil {
			k.PortGroup = col.dvpgName[v.Spec.DistributedVirtualPort.PortgroupKey]
		}
		if v.Spec.Ip != nil {
			k.IP, k.Netmask = v.Spec.Ip.IpAddress, v.Spec.Ip.SubnetMask
		}
		h.VMKernels = append(h.VMKernels, k)
	}
}

var serviceNames = map[string]string{
	"management": "Management", "vmotion": "vMotion", "vSphereProvisioning": "Provisioning",
	"faultToleranceLogging": "FT logging", "vSphereReplication": "Replication", "vSphereReplicationNFC": "Replication NFC",
	"vsan": "vSAN", "vsanWitness": "vSAN witness", "vSphereBackupNFC": "Backup NFC", "nvmeTcp": "NVMe/TCP", "nvmeRdma": "NVMe/RDMA",
}

func serviceName(t string) string {
	if n, ok := serviceNames[t]; ok {
		return n
	}
	return t
}

func hbas(list []types.BaseHostHostBusAdapter) []inventory.HBA {
	out := make([]inventory.HBA, 0, len(list))
	for _, b := range list {
		a := b.GetHostHostBusAdapter()
		hba := inventory.HBA{Device: a.Device, Model: a.Model, Driver: a.Driver, Status: a.Status, Type: "Other"}
		switch t := b.(type) {
		case *types.HostFibreChannelOverEthernetHba:
			hba.Type, hba.WWN = "FCoE", wwn(t.PortWorldWideName)
		case *types.HostFibreChannelHba:
			hba.Type, hba.WWN = "Fibre Channel", wwn(t.PortWorldWideName)
		case *types.HostInternetScsiHba:
			hba.Type, hba.WWN = "iSCSI", t.IScsiName
		case *types.HostSerialAttachedHba:
			hba.Type, hba.WWN = "SAS", t.NodeWorldWideName
		case *types.HostBlockHba:
			hba.Type = "Block"
		case *types.HostParallelScsiHba:
			hba.Type = "SCSI"
		case *types.HostPcieHba:
			hba.Type = "PCIe"
		case *types.HostTcpHba:
			hba.Type = "NVMe/TCP"
		case *types.HostRdmaHba:
			hba.Type = "RDMA"
		}
		out = append(out, hba)
	}
	return out
}

// wwn formats a 64-bit world wide name as colon-separated hex.
func wwn(n int64) string {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, n) // writing to a bytes.Buffer cannot fail
	parts := make([]string, 0, 8)
	for _, b := range buf.Bytes() {
		parts = append(parts, hex.EncodeToString([]byte{b}))
	}
	return strings.Join(parts, ":")
}

func (col *collector) multipaths(sd *types.HostStorageDeviceInfo) []inventory.Multipath {
	if sd.MultipathInfo == nil {
		return nil
	}
	canonical := map[string]string{} // ScsiLun key -> canonical name
	for _, l := range sd.ScsiLun {
		sl := l.GetScsiLun()
		canonical[sl.Key] = sl.CanonicalName
	}
	var out []inventory.Multipath
	for _, lun := range sd.MultipathInfo.Lun {
		name := canonical[lun.Lun]
		ds, ok := col.lunDS[name]
		if !ok {
			continue // local boot disks, RDMs and unused LUNs are noise here
		}
		m := inventory.Multipath{Datastore: ds, LUN: name, Paths: len(lun.Path)}
		if lun.Policy != nil {
			m.Policy = lun.Policy.GetHostMultipathInfoLogicalUnitPolicy().Policy
		}
		for _, p := range lun.Path {
			switch p.State {
			case "active":
				m.Active++
			case "dead":
				m.Dead++
			}
		}
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b inventory.Multipath) int { return strings.Compare(a.Datastore, b.Datastore) })
	return out
}
