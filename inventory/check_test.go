// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

package inventory

import (
	"errors"
	"testing"
)

func TestCheck(t *testing.T) {
	ok := &Inventory{SchemaVersion: SchemaVersion}
	if err := ok.Check(); err != nil {
		t.Errorf("valid scan: %v", err)
	}
	var ve *VersionError
	if err := (&Inventory{SchemaVersion: 99}).Check(); !errors.As(err, &ve) || ve.Got != 99 {
		t.Errorf("wrong version: %v", err)
	}
	for name, inv := range map[string]*Inventory{
		"VMs":      {SchemaVersion: SchemaVersion, VMs: make([]VM, MaxVMs+1)},
		"hosts":    {SchemaVersion: SchemaVersion, Hosts: make([]Host, MaxHosts+1)},
		"clusters": {SchemaVersion: SchemaVersion, Clusters: make([]Cluster, MaxClusters+1)},
		"other":    {SchemaVersion: SchemaVersion, Files: make([]DatastoreFile, MaxOther/2+1), Datastores: make([]Datastore, MaxOther/2)},
	} {
		if err := inv.Check(); !errors.Is(err, ErrTooLarge) {
			t.Errorf("too many %s: %v", name, err)
		}
	}
}
