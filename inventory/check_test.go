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

func TestCheckSources(t *testing.T) {
	src := func(id string) Source { return Source{Server: "vc-" + id, InstanceID: id} }
	good := &Inventory{SchemaVersion: SchemaVersion, Sources: []Source{src("a"), src("b")},
		VMs: []VM{{Origin: "a"}, {Origin: "b"}, {}}}
	if err := good.Check(); err != nil {
		t.Errorf("valid combined scan: %v", err)
	}
	many := &Inventory{SchemaVersion: SchemaVersion}
	for i := range MaxSources + 1 {
		many.Sources = append(many.Sources, src(string(rune('a'+i))))
	}
	if err := many.Check(); !errors.Is(err, ErrTooLarge) {
		t.Errorf("too many vCenters: %v", err)
	}
	for name, inv := range map[string]*Inventory{
		"duplicate":          {SchemaVersion: SchemaVersion, Sources: []Source{src("a"), src("a")}},
		"empty origin":       {SchemaVersion: SchemaVersion, Sources: []Source{src("a"), {}}},
		"unknown origin":     {SchemaVersion: SchemaVersion, Sources: []Source{src("a"), src("b")}, Hosts: []Host{{Origin: "c"}}},
		"origin, no sources": {SchemaVersion: SchemaVersion, Files: []DatastoreFile{{Origin: "a"}}},
	} {
		if err := inv.Check(); !errors.Is(err, ErrBadSources) {
			t.Errorf("%s: %v", name, err)
		}
	}
	live := &Inventory{Source: Source{Kind: SourceLive}, Sources: []Source{{Kind: SourceLive}, {Kind: SourceLive}}}
	live.MarkImported()
	if live.Source.Kind != SourceImported || live.Sources[0].Kind != SourceImported || live.Sources[1].Kind != SourceImported {
		t.Errorf("MarkImported left a live source: %+v", live)
	}
}
