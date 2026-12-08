// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package inventory_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/burrowscope/burrowscope/demo"
	"github.com/burrowscope/burrowscope/inventory"
)

// oldDecode is how scans were read before Decode: all of it, then Check.
func oldDecode(data []byte) (*inventory.Inventory, error) {
	var inv inventory.Inventory
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&inv); err != nil {
		return nil, err
	}
	if err := inv.Check(); err != nil {
		return nil, err
	}
	return &inv, nil
}

// combined is a scan of two vCenters, as Pro's combining makes it.
func combined(now time.Time) *inventory.Inventory {
	a, b := demo.Inventory(now), demo.Inventory(now.Add(-time.Hour))
	a.Source.InstanceID, b.Source.InstanceID = "vc-a", "vc-b"
	inv := *a
	inv.Sources = []inventory.Source{a.Source, b.Source}
	inv.VMs = append(append([]inventory.VM(nil), a.VMs...), b.VMs...)
	inv.Hosts = append(append([]inventory.Host(nil), a.Hosts...), b.Hosts...)
	inv.Files = append(append([]inventory.DatastoreFile(nil), a.Files...), b.Files...)
	for i := range inv.VMs {
		inv.VMs[i].Origin = map[bool]string{true: "vc-a", false: "vc-b"}[i < len(a.VMs)]
	}
	for i := range inv.Hosts {
		inv.Hosts[i].Origin = map[bool]string{true: "vc-a", false: "vc-b"}[i < len(a.Hosts)]
	}
	for i := range inv.Files {
		inv.Files[i].Origin = map[bool]string{true: "vc-a", false: "vc-b"}[i < len(a.Files)]
	}
	return &inv
}

// Every scan the plain decoder accepts decodes to the same inventory.
func TestDecodeMatchesPlainDecoder(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	inputs := map[string][]byte{}
	for name, inv := range map[string]*inventory.Inventory{"demo": demo.Inventory(now), "combined": combined(now)} {
		if err := inv.Check(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		b, err := json.Marshal(inv)
		if err != nil {
			t.Fatal(err)
		}
		inputs[name] = b
	}
	v := `"schemaVersion":1`
	for name, s := range map[string]string{
		"minimal":         `{` + v + `}`,
		"empty lists":     `{` + v + `,"vms":[],"hosts":[],"sources":[],"notCollected":[]}`,
		"null lists":      `{` + v + `,"vms":null,"files":null,"notCollectedReasons":null}`,
		"keys any case":   `{"SchemaVersion":1,"VMS":[{"Name":"a","DISKS":[{"label":"d"}]}],"Hosts":[{"name":"h"}]}`,
		"unknown keys":    `{` + v + `,"future":[1,2,{"x":[]}],"vms":[{"name":"a","later":{"y":[3]}}]}`,
		"trailing data":   `{` + v + `,"vms":[{"name":"a"}]} trailing`,
		"version last":    `{"vms":[{"name":"a"}],` + v + `}`,
		"reasons":         `{` + v + `,"notCollected":["files"],"notCollectedReasons":{"files":"no access"}}`,
		"nested lists":    `{` + v + `,"vms":[{"nics":[{"ips":["10.0.0.1","fe80::1"]}],"snapshots":[{"name":"s"}]}],"datastores":[{"hosts":["h1","h2"],"extents":["e"]}]}`,
		"escaped strings": `{` + v + `,"vms":[{"name":"a,\"[{b","annotation":"\\\"]}"}]}`,
	} {
		inputs[name] = []byte(s)
	}
	for name, b := range inputs {
		want, err := oldDecode(b)
		if err != nil {
			t.Fatalf("%s: plain decoder: %v", name, err)
		}
		got, err := inventory.Decode(bytes.NewReader(b))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: decoded differently", name)
		}
	}
}

// Decode refuses what Check refuses, with the same errors, and malformed
// JSON with a JSON error.
func TestDecodeRefuses(t *testing.T) {
	var ve *inventory.VersionError
	if _, err := inventory.Decode(strings.NewReader(`{"schemaVersion":99,"vms":[{}]}`)); !errors.As(err, &ve) || ve.Got != 99 {
		t.Errorf("version 99: %v", err)
	}
	if _, err := inventory.Decode(strings.NewReader(`null`)); !errors.As(err, &ve) || ve.Got != 0 {
		t.Errorf("null: %v", err)
	}
	if _, err := inventory.Decode(strings.NewReader(`{"schemaVersion":1,"hosts":[{"origin":"x"}]}`)); !errors.Is(err, inventory.ErrBadSources) {
		t.Errorf("unknown origin: %v", err)
	}
	many := `{"schemaVersion":1,"sources":[` + strings.Repeat(`{"server":"a"},`, inventory.MaxSources) + `{"server":"b"}]}`
	if _, err := inventory.Decode(strings.NewReader(many)); !errors.Is(err, inventory.ErrTooLarge) {
		t.Errorf("too many vCenters: %v", err)
	}
	clusters := `{"schemaVersion":1,"clusters":[{}` + strings.Repeat(`,{}`, inventory.MaxClusters) + `]}`
	if _, err := inventory.Decode(strings.NewReader(clusters)); !errors.Is(err, inventory.ErrTooLarge) {
		t.Errorf("too many clusters: %v", err)
	}
	for _, s := range []string{``, `[]`, `5`, `{"schemaVersion":1,"vms":[{}`, `{"schemaVersion":1,"vms":{}}`, `{"schemaVersion":1,"vms":[{"vcpu":"x"}]}`, `{"schemaVersion":"1"}`} {
		inv, err := inventory.Decode(strings.NewReader(s))
		if err == nil || inv != nil || errors.Is(err, inventory.ErrTooLarge) || errors.As(err, &ve) {
			t.Errorf("%q: %v, %v", s, inv, err)
		}
	}
}

// decodeAlloc decodes data and returns the error and the bytes allocated
// while doing so.
func decodeAlloc(data []byte) (uint64, error) {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := inventory.Decode(bytes.NewReader(data))
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc, err
}

// JSON is far smaller than what it decodes to (an empty VM is 3 bytes of
// JSON and ~800 bytes of memory), so a scan over the caps must be refused
// while it is decoded, not after.
func TestDecodeStopsAtTheCaps(t *testing.T) {
	emptyVMs := func(n int) []byte {
		return []byte(`{"schemaVersion":1,"vms":[{}` + strings.Repeat(`,{}`, n-1) + `]}`)
	}
	// Just over the cap, and a million empty VMs: 3 MB, ~4 GB to decode in
	// full. Past the cap, more input must cost nothing more.
	atCap, errAtCap := decodeAlloc(emptyVMs(inventory.MaxVMs + 1))
	alloc, err := decodeAlloc(emptyVMs(1_000_000))
	if !errors.Is(errAtCap, inventory.ErrTooLarge) || !errors.Is(err, inventory.ErrTooLarge) || alloc > atCap+atCap/4 {
		t.Errorf("many VMs: %v after %d MB, %d MB at the cap", err, alloc>>20, atCap>>20)
	}

	// One VM with ten million disks: 30 MB, ~3 GB decoded in full.
	disks := []byte(`{"schemaVersion":1,"vms":[{"disks":[{}` + strings.Repeat(`,{}`, 10_000_000) + `]}]}`)
	alloc, err = decodeAlloc(disks)
	if !errors.Is(err, inventory.ErrTooLarge) || alloc > 4*uint64(len(disks)) {
		t.Errorf("many disks: %v after %d MB", err, alloc>>20)
	}
}
