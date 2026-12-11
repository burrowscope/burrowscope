// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package inventory

import (
	"cmp"
	"errors"
	"fmt"
)

// Limits on a saved scan, well above real environments, so a crafted file
// can't make report building (clusters × VMs) run for hours or exhaust
// memory. MaxScanBytes is the largest scan file, as JSON: room for a scan
// at the object caps (about 700 MiB with objects the size of the demo's,
// ~900 MiB at 4.4 KiB per VM with its files), twice over. Decoding keeps
// what the caps allow plus the file's own text (strings cost what they
// take in the file), and never buffers a value whole (see Decode).
const (
	MaxScanBytes = 2 << 30
	MaxVMs       = 200_000
	MaxHosts     = 20_000
	MaxClusters  = 2_000
	MaxOther     = 2_000_000 // pools, datastores, switches, port groups, licenses, files and unlisted datastores together
	// MaxSources is how many vCenters a combined scan holds.
	MaxSources = 10
)

// ErrTooLarge is returned by Check for a scan over the limits.
var ErrTooLarge = errors.New("this scan file is larger than BurrowScope supports")

// VersionError is returned by Check for a scan of another schema version.
type VersionError struct{ Got int }

func (e *VersionError) Error() string {
	return fmt.Sprintf("unsupported scan file version %d (expected %d)", e.Got, SchemaVersion)
}

// ErrBadSources is returned by Check for a combined scan whose vCenters
// don't add up: duplicate or empty origins, or objects naming a vCenter the
// scan doesn't list.
var ErrBadSources = errors.New("this scan file's list of vCenters is not valid")

// Check verifies a scan read from outside (a file the user opened, a
// history on disk) before anything uses it: its schema version, the
// object-count limits, and a combined scan's vCenters (at most MaxSources,
// each object's Origin one of them).
func (inv *Inventory) Check() error {
	if inv.SchemaVersion != SchemaVersion {
		return &VersionError{Got: inv.SchemaVersion}
	}
	other := len(inv.ResourcePools) + len(inv.Datastores) + len(inv.DVSwitches) + len(inv.DVPortGroups) + len(inv.Licenses) + len(inv.Files) + len(inv.FilesUnlisted)
	if len(inv.VMs) > MaxVMs || len(inv.Hosts) > MaxHosts || len(inv.Clusters) > MaxClusters || other > MaxOther || len(inv.Sources) > MaxSources {
		return ErrTooLarge
	}
	return inv.checkOrigins()
}

// Origin is how a combined scan names the vCenter src describes.
func Origin(src Source) string { return cmp.Or(src.InstanceID, src.Server) }

func (inv *Inventory) checkOrigins() error {
	known := make(map[string]bool, len(inv.Sources))
	for _, src := range inv.Sources {
		o := Origin(src)
		if o == "" || known[o] {
			return ErrBadSources
		}
		known[o] = true
	}
	ok := func(o string) bool { return o == "" || known[o] }
	for i := range inv.VMs {
		if !ok(inv.VMs[i].Origin) {
			return ErrBadSources
		}
	}
	for i := range inv.Hosts {
		if !ok(inv.Hosts[i].Origin) {
			return ErrBadSources
		}
	}
	for i := range inv.Clusters {
		if !ok(inv.Clusters[i].Origin) {
			return ErrBadSources
		}
	}
	for i := range inv.ResourcePools {
		if !ok(inv.ResourcePools[i].Origin) {
			return ErrBadSources
		}
	}
	for i := range inv.Datastores {
		if !ok(inv.Datastores[i].Origin) {
			return ErrBadSources
		}
	}
	for i := range inv.DVSwitches {
		if !ok(inv.DVSwitches[i].Origin) {
			return ErrBadSources
		}
	}
	for i := range inv.DVPortGroups {
		if !ok(inv.DVPortGroups[i].Origin) {
			return ErrBadSources
		}
	}
	for i := range inv.Licenses {
		if !ok(inv.Licenses[i].Origin) {
			return ErrBadSources
		}
	}
	for i := range inv.Files {
		if !ok(inv.Files[i].Origin) {
			return ErrBadSources
		}
	}
	for i := range inv.FilesUnlisted {
		if !ok(inv.FilesUnlisted[i].Origin) {
			return ErrBadSources
		}
	}
	return nil
}

// MarkImported marks a scan read from a file (or a history) as a saved
// scan, a combined scan's vCenters included, so nothing treats it as live.
func (inv *Inventory) MarkImported() {
	inv.Source.Kind = SourceImported
	for i := range inv.Sources {
		inv.Sources[i].Kind = SourceImported
	}
}
