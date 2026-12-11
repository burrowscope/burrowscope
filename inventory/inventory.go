// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package inventory defines the point-in-time snapshot of a vSphere
// environment that BurrowScope collects, saves and reports on.
//
// The model is deliberately plain data: collectors (live vSphere, demo,
// saved-scan import) fill it in, and the report package derives every view
// and finding from it. Nothing in here talks to the network.
package inventory

import "time"

// SchemaVersion is bumped whenever a saved scan's JSON shape changes
// incompatibly.
const SchemaVersion = 1

// Inventory is one complete scan.
type Inventory struct {
	SchemaVersion int             `json:"schemaVersion"`
	Source        Source          `json:"source"`
	VMs           []VM            `json:"vms"`
	Hosts         []Host          `json:"hosts"`
	Clusters      []Cluster       `json:"clusters"`
	ResourcePools []ResourcePool  `json:"resourcePools"`
	Datastores    []Datastore     `json:"datastores"`
	DVSwitches    []DVSwitch      `json:"dvSwitches"`
	DVPortGroups  []DVPortGroup   `json:"dvPortGroups"`
	Licenses      []License       `json:"licenses"`
	Files         []DatastoreFile `json:"files"`
	// FilesUnlisted names the datastores whose files are not in Files,
	// and why, when listing them partly failed: Files (and the orphans
	// found in it) is then incomplete. Empty when every datastore was
	// listed, or when the views weren't collected at all (NotCollected).
	FilesUnlisted []UnlistedDatastore `json:"filesUnlisted,omitempty"`

	// Sources lists the scans a combined scan was made from, one per
	// vCenter, and objects name theirs in Origin (Source.InstanceID, or
	// Source.Server when there is none). Empty for a scan of one vCenter.
	Sources []Source `json:"sources,omitempty"`

	// NotCollected lists report view IDs the collector did not gather, so the
	// UI can say "not collected" instead of showing a misleading empty table.
	NotCollected []string `json:"notCollected,omitempty"`
	// NotCollectedReasons says why, per view ID, in words for the user.
	NotCollectedReasons map[string]string `json:"notCollectedReasons,omitempty"`
}

// SourceKind says where an inventory came from.
type SourceKind string

// Source kinds.
const (
	SourceLive     SourceKind = "live"
	SourceDemo     SourceKind = "demo"
	SourceImported SourceKind = "imported"
)

// Source describes the scanned endpoint and the scan itself.
type Source struct {
	Kind        SourceKind    `json:"kind"`
	Server      string        `json:"server"`
	Username    string        `json:"username,omitempty"`
	FullName    string        `json:"fullName"`
	Version     string        `json:"version"`
	Build       string        `json:"build"`
	APIVersion  string        `json:"apiVersion"`
	APIType     string        `json:"apiType"`
	InstanceID  string        `json:"instanceId"`
	CollectedAt time.Time     `json:"collectedAt"`
	Duration    time.Duration `json:"duration"`
}

// AsOf is when the scan was collected: the latest CollectedAt of Source
// and, in a combined scan, Sources; fallback when there is none. A report
// measures ages (snapshots, uptime, license expiry) from it, so a saved
// scan reads as it did when it was taken.
func (inv *Inventory) AsOf(fallback time.Time) time.Time {
	var at time.Time
	for _, src := range append([]Source{inv.Source}, inv.Sources...) {
		if src.CollectedAt.After(at) {
			at = src.CollectedAt
		}
	}
	if at.IsZero() {
		return fallback
	}
	return at
}

// VM is a virtual machine or template.
type VM struct {
	// Origin names the vCenter this came from in a combined scan (see
	// Inventory.Sources); empty in a scan of one vCenter.
	Origin        string    `json:"origin,omitempty"`
	Name          string    `json:"name"`
	MoRef         string    `json:"moref"`
	UUID          string    `json:"uuid"`
	InstanceUUID  string    `json:"instanceUuid"`
	Template      bool      `json:"template"`
	PowerState    string    `json:"powerState"` // poweredOn, poweredOff, suspended
	Connection    string    `json:"connection"`
	Cluster       string    `json:"cluster"`
	Host          string    `json:"host"`
	Folder        string    `json:"folder"`
	ResourcePool  string    `json:"resourcePool"`
	Datastore     string    `json:"datastore"` // datastore holding the .vmx
	VMXPath       string    `json:"vmxPath"`
	Annotation    string    `json:"annotation"`
	GuestID       string    `json:"guestId"`
	ConfiguredOS  string    `json:"configuredOs"`
	GuestOS       string    `json:"guestOs"` // as reported by Tools
	GuestHostname string    `json:"guestHostname"`
	PrimaryIP     string    `json:"primaryIp"`
	Firmware      string    `json:"firmware"`
	HWVersion     string    `json:"hwVersion"`
	CBTEnabled    bool      `json:"cbtEnabled"`
	BootTime      time.Time `json:"bootTime"`
	ConfigChanged time.Time `json:"configChanged"`

	VCPU              int    `json:"vcpu"`
	CoresPerSocket    int    `json:"coresPerSocket"`
	CPUReservationMHz int64  `json:"cpuReservationMhz"`
	CPULimitMHz       int64  `json:"cpuLimitMhz"` // -1 = unlimited
	CPUShares         string `json:"cpuShares"`
	CPUHotAdd         bool   `json:"cpuHotAdd"`
	CPUUsageMHz       int64  `json:"cpuUsageMhz"`

	MemoryMB         int64  `json:"memoryMb"`
	MemReservationMB int64  `json:"memReservationMb"`
	MemLimitMB       int64  `json:"memLimitMb"` // -1 = unlimited
	MemShares        string `json:"memShares"`
	MemHotAdd        bool   `json:"memHotAdd"`
	ActiveMemMB      int64  `json:"activeMemMb"`
	BalloonedMB      int64  `json:"balloonedMb"`
	SwappedMB        int64  `json:"swappedMb"`

	ProvisionedBytes int64 `json:"provisionedBytes"`
	UsedBytes        int64 `json:"usedBytes"`

	Tools      Tools         `json:"tools"`
	Disks      []Disk        `json:"disks"`
	NICs       []NIC         `json:"nics"`
	Partitions []Partition   `json:"partitions"`
	Snapshots  []Snapshot    `json:"snapshots"`
	Media      []MediaDevice `json:"media"`
}

// PoweredOn reports whether the VM is running.
func (v VM) PoweredOn() bool { return v.PowerState == "poweredOn" }

// Tools is the VMware Tools state of a VM.
type Tools struct {
	Status        string `json:"status"`        // ok, old, notRunning, notInstalled
	VersionStatus string `json:"versionStatus"` // guestToolsCurrent, guestToolsNeedUpgrade, ...
	RunningStatus string `json:"runningStatus"`
	Version       string `json:"version"`
	UpgradePolicy string `json:"upgradePolicy"`
}

// Disk is a virtual disk.
type Disk struct {
	Label          string `json:"label"`
	CapacityBytes  int64  `json:"capacityBytes"`
	Thin           bool   `json:"thin"`
	RDM            string `json:"rdm,omitempty"` // physical / virtual compatibility
	Datastore      string `json:"datastore"`
	FileName       string `json:"fileName"`
	Controller     string `json:"controller"` // e.g. "SCSI 0:1"
	ControllerType string `json:"controllerType"`
	Mode           string `json:"mode"`
	Sharing        string `json:"sharing"`
}

// NIC is a virtual network adapter.
type NIC struct {
	Label          string   `json:"label"`
	Type           string   `json:"type"`
	Network        string   `json:"network"`
	MAC            string   `json:"mac"`
	Connected      bool     `json:"connected"`
	StartConnected bool     `json:"startConnected"`
	IPs            []string `json:"ips"`
}

// Partition is a guest file system as reported by VMware Tools.
type Partition struct {
	Path          string `json:"path"`
	CapacityBytes int64  `json:"capacityBytes"`
	FreeBytes     int64  `json:"freeBytes"`
}

// Snapshot is one VM snapshot.
type Snapshot struct {
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Created     time.Time `json:"created"`
	SizeBytes   int64     `json:"sizeBytes"`
	Quiesced    bool      `json:"quiesced"`
	PowerState  string    `json:"powerState"`
	Current     bool      `json:"current"`
	Parent      string    `json:"parent"`
	// Memory is whether the snapshot saved the VM's memory, from its file
	// layout; nil when unknown (no layout, or a scan taken before it was
	// recorded).
	Memory *bool `json:"memory,omitempty"`
}

// MediaDevice is a CD/DVD drive or USB device attached to a VM.
type MediaDevice struct {
	Label     string `json:"label"`
	Kind      string `json:"kind"` // CD/DVD, USB
	Type      string `json:"type"` // ISO, Host device, Passthrough, ...
	Backing   string `json:"backing"`
	Connected bool   `json:"connected"`
}

// Host is an ESXi host.
type Host struct {
	// Origin names the vCenter this came from in a combined scan (see
	// Inventory.Sources); empty in a scan of one vCenter.
	Origin  string `json:"origin,omitempty"`
	Name    string `json:"name"`
	MoRef   string `json:"moref"`
	Cluster string `json:"cluster"`
	// ClusterMoRef is the cluster's MoRef: a cluster name is unique only
	// within a datacenter. Empty in older scans, which group by name.
	ClusterMoRef    string    `json:"clusterMoref,omitempty"`
	Vendor          string    `json:"vendor"`
	Model           string    `json:"model"`
	Serial          string    `json:"serial"`
	BIOSVersion     string    `json:"biosVersion"`
	BIOSDate        time.Time `json:"biosDate"`
	CPUModel        string    `json:"cpuModel"`
	CPUSockets      int       `json:"cpuSockets"`
	CPUCores        int       `json:"cpuCores"`
	CPUThreads      int       `json:"cpuThreads"`
	CPUMHz          int64     `json:"cpuMhz"`
	MemoryBytes     int64     `json:"memoryBytes"`
	CPUUsageMHz     int64     `json:"cpuUsageMhz"`
	MemUsageMB      int64     `json:"memUsageMb"`
	Version         string    `json:"version"`
	Build           string    `json:"build"`
	FullName        string    `json:"fullName"`
	ConnectionState string    `json:"connectionState"`
	PowerState      string    `json:"powerState"`
	InMaintenance   bool      `json:"inMaintenance"`
	BootTime        time.Time `json:"bootTime"`
	VMCount         int       `json:"vmCount"`
	NTPServers      []string  `json:"ntpServers"`
	DNSServers      []string  `json:"dnsServers"`

	NICs       []HostNIC   `json:"nics"`
	HBAs       []HBA       `json:"hbas"`
	VMKernels  []VMKernel  `json:"vmkernels"`
	VSwitches  []VSwitch   `json:"vswitches"`
	PortGroups []PortGroup `json:"portGroups"`
	Multipaths []Multipath `json:"multipaths"`
}

// TotalCPUMHz is the host's raw CPU capacity.
func (h Host) TotalCPUMHz() int64 { return int64(h.CPUCores) * h.CPUMHz }

// HostNIC is a physical network adapter.
type HostNIC struct {
	Device    string `json:"device"`
	Driver    string `json:"driver"`
	MAC       string `json:"mac"`
	SpeedMbps int    `json:"speedMbps"` // 0 = link down
	Duplex    bool   `json:"duplex"`
	Switch    string `json:"switch"`
}

// HBA is a host storage adapter.
type HBA struct {
	Device string `json:"device"`
	Type   string `json:"type"`
	Model  string `json:"model"`
	Driver string `json:"driver"`
	Status string `json:"status"`
	WWN    string `json:"wwn"` // WWPN or iSCSI IQN
}

// VMKernel is a host VMkernel network interface.
type VMKernel struct {
	Device    string   `json:"device"`
	PortGroup string   `json:"portGroup"`
	IP        string   `json:"ip"`
	Netmask   string   `json:"netmask"`
	MAC       string   `json:"mac"`
	MTU       int      `json:"mtu"`
	Services  []string `json:"services"`
}

// VSwitch is a standard virtual switch.
type VSwitch struct {
	Name            string   `json:"name"`
	Ports           int      `json:"ports"`
	MTU             int      `json:"mtu"`
	Uplinks         []string `json:"uplinks"`
	Promiscuous     bool     `json:"promiscuous"`
	MACChanges      bool     `json:"macChanges"`
	ForgedTransmits bool     `json:"forgedTransmits"`
}

// PortGroup is a standard-switch port group.
type PortGroup struct {
	Name          string   `json:"name"`
	Switch        string   `json:"switch"`
	VLAN          int      `json:"vlan"`
	ActiveUplinks []string `json:"activeUplinks"`
}

// Multipath is the path state of one host-to-LUN connection.
type Multipath struct {
	Datastore string `json:"datastore"`
	LUN       string `json:"lun"`
	Policy    string `json:"policy"`
	Paths     int    `json:"paths"`
	Active    int    `json:"active"`
	Dead      int    `json:"dead"`
}

// Cluster is a vSphere cluster.
type Cluster struct {
	// Origin names the vCenter this came from in a combined scan (see
	// Inventory.Sources); empty in a scan of one vCenter.
	Origin         string `json:"origin,omitempty"`
	Name           string `json:"name"`
	MoRef          string `json:"moref"`
	HAEnabled      bool   `json:"haEnabled"`
	AdmissionCtrl  bool   `json:"admissionControl"`
	DRSEnabled     bool   `json:"drsEnabled"`
	DRSBehavior    string `json:"drsBehavior"`
	EVCMode        string `json:"evcMode"`
	Hosts          int    `json:"hosts"`
	EffectiveHosts int    `json:"effectiveHosts"`
	TotalCPUMHz    int64  `json:"totalCpuMhz"`
	TotalMemBytes  int64  `json:"totalMemBytes"`
	CPUCores       int    `json:"cpuCores"`
}

// ResourcePool is a resource pool (or vApp).
type ResourcePool struct {
	// Origin names the vCenter this came from in a combined scan (see
	// Inventory.Sources); empty in a scan of one vCenter.
	Origin            string `json:"origin,omitempty"`
	Name              string `json:"name"`
	Path              string `json:"path"`
	Cluster           string `json:"cluster"`
	CPUShares         string `json:"cpuShares"`
	MemShares         string `json:"memShares"`
	CPUReservationMHz int64  `json:"cpuReservationMhz"`
	CPULimitMHz       int64  `json:"cpuLimitMhz"` // -1 = unlimited
	CPUExpandable     bool   `json:"cpuExpandable"`
	MemReservationMB  int64  `json:"memReservationMb"`
	MemLimitMB        int64  `json:"memLimitMb"` // -1 = unlimited
	MemExpandable     bool   `json:"memExpandable"`
	VMs               int    `json:"vms"`
}

// Datastore is a datastore.
type Datastore struct {
	// Origin names the vCenter this came from in a combined scan (see
	// Inventory.Sources); empty in a scan of one vCenter.
	Origin           string   `json:"origin,omitempty"`
	Name             string   `json:"name"`
	MoRef            string   `json:"moref"`
	Type             string   `json:"type"`
	URL              string   `json:"url"`
	CapacityBytes    int64    `json:"capacityBytes"`
	FreeBytes        int64    `json:"freeBytes"`
	UncommittedBytes int64    `json:"uncommittedBytes"`
	Accessible       bool     `json:"accessible"`
	MaintenanceMode  string   `json:"maintenanceMode"`
	Hosts            []string `json:"hosts"`
	VMCount          int      `json:"vmCount"`
	Extents          []string `json:"extents"`
}

// ProvisionedBytes is used space plus space promised to thin disks.
func (d Datastore) ProvisionedBytes() int64 {
	return d.CapacityBytes - d.FreeBytes + d.UncommittedBytes
}

// DVSwitch is a distributed virtual switch.
type DVSwitch struct {
	// Origin names the vCenter this came from in a combined scan (see
	// Inventory.Sources); empty in a scan of one vCenter.
	Origin     string `json:"origin,omitempty"`
	Name       string `json:"name"`
	Version    string `json:"version"`
	Vendor     string `json:"vendor"`
	Hosts      int    `json:"hosts"`
	MTU        int    `json:"mtu"`
	Uplinks    int    `json:"uplinks"`
	NIOC       bool   `json:"nioc"`
	PortGroups int    `json:"portGroups"`
	Ports      int    `json:"ports"`
}

// DVPortGroup is a distributed port group.
type DVPortGroup struct {
	// Origin names the vCenter this came from in a combined scan (see
	// Inventory.Sources); empty in a scan of one vCenter.
	Origin  string `json:"origin,omitempty"`
	Name    string `json:"name"`
	Switch  string `json:"switch"`
	VLAN    string `json:"vlan"`
	Ports   int    `json:"ports"`
	Binding string `json:"binding"`
	Teaming string `json:"teaming"`
}

// License is one license key. Keys are masked at collection time and the
// full key never enters the inventory.
type License struct {
	// Origin names the vCenter this came from in a combined scan (see
	// Inventory.Sources); empty in a scan of one vCenter.
	Origin     string    `json:"origin,omitempty"`
	Name       string    `json:"name"`
	MaskedKey  string    `json:"maskedKey"`
	EditionKey string    `json:"editionKey"`
	Used       int       `json:"used"`
	Total      int       `json:"total"` // 0 = unlimited
	CostUnit   string    `json:"costUnit"`
	Expires    time.Time `json:"expires"` // zero = never
}

// DatastoreFile is a file found on a datastore.
type DatastoreFile struct {
	// Origin names the vCenter this came from in a combined scan (see
	// Inventory.Sources); empty in a scan of one vCenter.
	Origin    string    `json:"origin,omitempty"`
	Datastore string    `json:"datastore"`
	Path      string    `json:"path"`
	Type      string    `json:"type"`
	SizeBytes int64     `json:"sizeBytes"`
	Modified  time.Time `json:"modified"`
	// Orphan is non-empty when no inventory object references the file.
	Orphan string `json:"orphan,omitempty"`
}

// UnlistedDatastore is a datastore whose files could not be listed.
type UnlistedDatastore struct {
	// Origin names the vCenter this came from in a combined scan (see
	// Inventory.Sources); empty in a scan of one vCenter.
	Origin    string `json:"origin,omitempty"`
	Datastore string `json:"datastore"`
	// Reason says why, in words for the user.
	Reason string `json:"reason"`
}

// MaskLicenseKey keeps only the last group of a license key.
func MaskLicenseKey(key string) string {
	const keep = 5
	if len(key) <= keep {
		return "•••••"
	}
	return "•••••-" + key[len(key)-keep:]
}
