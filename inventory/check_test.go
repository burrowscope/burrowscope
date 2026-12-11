// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package inventory

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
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
		"unlisted": {SchemaVersion: SchemaVersion, FilesUnlisted: make([]UnlistedDatastore, MaxOther/2+1), Files: make([]DatastoreFile, MaxOther/2)},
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

func TestVersionErrorMessage(t *testing.T) {
	want := fmt.Sprintf("unsupported scan file version 7 (expected %d)", SchemaVersion)
	if got := (&Inventory{SchemaVersion: 7}).Check(); got == nil || got.Error() != want {
		t.Errorf("got %v, want %q", got, want)
	}
}

// Every kind of object is checked: one naming an unknown vCenter makes the
// scan invalid, and one naming a listed vCenter (or none) is fine.
func TestCheckOriginsOfEveryKind(t *testing.T) {
	kinds := map[string]func(inv *Inventory, origin string){
		"VM":         func(inv *Inventory, o string) { inv.VMs = []VM{{Origin: o}} },
		"host":       func(inv *Inventory, o string) { inv.Hosts = []Host{{Origin: o}} },
		"cluster":    func(inv *Inventory, o string) { inv.Clusters = []Cluster{{Origin: o}} },
		"pool":       func(inv *Inventory, o string) { inv.ResourcePools = []ResourcePool{{Origin: o}} },
		"datastore":  func(inv *Inventory, o string) { inv.Datastores = []Datastore{{Origin: o}} },
		"switch":     func(inv *Inventory, o string) { inv.DVSwitches = []DVSwitch{{Origin: o}} },
		"port group": func(inv *Inventory, o string) { inv.DVPortGroups = []DVPortGroup{{Origin: o}} },
		"license":    func(inv *Inventory, o string) { inv.Licenses = []License{{Origin: o}} },
		"file":       func(inv *Inventory, o string) { inv.Files = []DatastoreFile{{Origin: o}} },
		"unlisted":   func(inv *Inventory, o string) { inv.FilesUnlisted = []UnlistedDatastore{{Origin: o}} },
	}
	for name, set := range kinds {
		for origin, valid := range map[string]bool{"a": true, "vc-b": true, "": true, "c": false} {
			// Origin falls back to the server when a vCenter has no instance ID.
			inv := &Inventory{SchemaVersion: SchemaVersion, Sources: []Source{{Server: "vc-a", InstanceID: "a"}, {Server: "vc-b"}}}
			set(inv, origin)
			err := inv.Check()
			if valid && err != nil {
				t.Errorf("%s from %q: %v", name, origin, err)
			}
			if !valid && !errors.Is(err, ErrBadSources) {
				t.Errorf("%s from unknown %q: %v", name, origin, err)
			}
		}
	}
	if !strings.Contains(ErrBadSources.Error(), "vCenters") || !strings.Contains(ErrTooLarge.Error(), "larger") {
		t.Errorf("messages: %q, %q", ErrBadSources, ErrTooLarge)
	}
}

func TestAsOf(t *testing.T) {
	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	day := func(n int) time.Time { return now.AddDate(0, 0, -n) }
	for name, c := range map[string]struct {
		inv  Inventory
		want time.Time
	}{
		"no time":         {Inventory{}, now},
		"one vCenter":     {Inventory{Source: Source{CollectedAt: day(60)}}, day(60)},
		"combined":        {Inventory{Source: Source{CollectedAt: day(9)}, Sources: []Source{{CollectedAt: day(5)}, {CollectedAt: day(7)}}}, day(5)},
		"combined, older": {Inventory{Source: Source{CollectedAt: day(2)}, Sources: []Source{{CollectedAt: day(5)}, {}}}, day(2)},
	} {
		if got := c.inv.AsOf(now); !got.Equal(c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}
