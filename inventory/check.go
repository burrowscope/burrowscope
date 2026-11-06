// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

package inventory

import (
	"errors"
	"fmt"
)

// Limits on a saved scan, well above real environments, so a crafted file
// can't make report building (clusters × VMs) run for hours or exhaust
// memory. MaxScanBytes is the largest scan file, as JSON.
const (
	MaxScanBytes = 256 << 20
	MaxVMs       = 200_000
	MaxHosts     = 20_000
	MaxClusters  = 2_000
	MaxOther     = 2_000_000 // pools, datastores, switches, port groups, licenses and files together
)

// ErrTooLarge is returned by Check for a scan over the limits.
var ErrTooLarge = errors.New("this scan file is larger than BurrowScope supports")

// VersionError is returned by Check for a scan of another schema version.
type VersionError struct{ Got int }

func (e *VersionError) Error() string {
	return fmt.Sprintf("unsupported scan file version %d (expected %d)", e.Got, SchemaVersion)
}

// Check verifies a scan read from outside (a file the user opened, a
// history on disk) before anything uses it: its schema version and the
// object-count limits.
func (inv *Inventory) Check() error {
	if inv.SchemaVersion != SchemaVersion {
		return &VersionError{Got: inv.SchemaVersion}
	}
	other := len(inv.ResourcePools) + len(inv.Datastores) + len(inv.DVSwitches) + len(inv.DVPortGroups) + len(inv.Licenses) + len(inv.Files)
	if len(inv.VMs) > MaxVMs || len(inv.Hosts) > MaxHosts || len(inv.Clusters) > MaxClusters || other > MaxOther {
		return ErrTooLarge
	}
	return nil
}
