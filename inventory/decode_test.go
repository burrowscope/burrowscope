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
		"unlisted":        `{` + v + `,"filesUnlisted":[{"datastore":"ds","reason":"r","origin":""}]}`,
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

	// Unlisted datastores count with the other objects, so a scan can't
	// hold millions of them for the report to describe.
	unlisted := []byte(`{"schemaVersion":1,"filesUnlisted":[{}` + strings.Repeat(`,{}`, inventory.MaxOther) + `]}`)
	if _, err := inventory.Decode(bytes.NewReader(unlisted)); !errors.Is(err, inventory.ErrTooLarge) {
		t.Errorf("many unlisted datastores: %v", err)
	}

	// One VM with ten million disks: 30 MB, ~3 GB decoded in full.
	disks := []byte(`{"schemaVersion":1,"vms":[{"disks":[{}` + strings.Repeat(`,{}`, 10_000_000) + `]}]}`)
	alloc, err = decodeAlloc(disks)
	if !errors.Is(err, inventory.ErrTooLarge) || alloc > 4*uint64(len(disks)) {
		t.Errorf("many disks: %v after %d MB", err, alloc>>20)
	}
}

// A scan at the object caps, made of objects the size of the demo's, fits
// under the byte cap: a scan BurrowScope saved or exported itself can be
// opened again. (At 256 MiB, ~52,000 VMs with their files was the limit.)
func TestByteCapFitsTheObjectCaps(t *testing.T) {
	inv := demo.Inventory(time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC))
	each := func(list any, n int) int64 {
		b, err := json.Marshal(list)
		if err != nil || n == 0 {
			t.Fatalf("demo list of %d: %v", n, err)
		}
		return int64(len(b)) / int64(n)
	}
	need := inventory.MaxVMs*each(inv.VMs, len(inv.VMs)) +
		inventory.MaxHosts*each(inv.Hosts, len(inv.Hosts)) +
		inventory.MaxClusters*each(inv.Clusters, len(inv.Clusters)) +
		inventory.MaxOther*each(inv.Files, len(inv.Files))
	if need > inventory.MaxScanBytes {
		t.Errorf("a scan at the caps is ~%d MiB, over MaxScanBytes (%d MiB)", need>>20, inventory.MaxScanBytes>>20)
	}
}

// One value (a VM, a member such as source, a key) larger than any real
// one is refused while it is read, before the decoder buffers all of it: a
// file the size of the byte cap must not become a single huge string held
// three times over (read buffer, raw copy, decoded).
func TestDecodeRefusesAHugeValue(t *testing.T) {
	huge := strings.Repeat("a", 128<<20)
	for name, s := range map[string]string{
		"annotation": `{"schemaVersion":1,"vms":[{"annotation":"` + huge + `"}]}`,
		"member":     `{"schemaVersion":1,"source":{"server":"` + huge + `"}}`,
		"key":        `{"schemaVersion":1,"` + huge + `":1}`,
	} {
		alloc, err := decodeAlloc([]byte(s))
		// Read buffers grow by doubling to ~2×16 MiB: ~64 MiB in all.
		if !errors.Is(err, inventory.ErrTooLarge) || alloc > 96<<20 {
			t.Errorf("%s: %v after %d MiB", name, err, alloc>>20)
		}
	}
	// A big but real value still decodes: a VM with 2,000 disks.
	disks := `{"schemaVersion":1,"vms":[{"name":"big","disks":[` + strings.TrimSuffix(strings.Repeat(`{"label":"Hard disk","fileName":"[datastore-with-a-long-name] some-vm/some-vm_1.vmdk"},`, 2000), ",") + `]}]}`
	if inv, err := inventory.Decode(strings.NewReader(disks)); err != nil || len(inv.VMs[0].Disks) != 2000 {
		t.Errorf("VM with 2,000 disks: %v", err)
	}
}

// A scan has a few members; millions of tiny ones (unknown or repeated),
// each decoded on its own, are refused at once instead of costing minutes.
func TestDecodeRefusesManyMembers(t *testing.T) {
	many := []byte(`{"schemaVersion":1` + strings.Repeat(`,"a":0`, 2_000_000) + `}`)
	start := time.Now()
	alloc, err := decodeAlloc(many)
	if !errors.Is(err, inventory.ErrTooLarge) || alloc > 1<<20 || time.Since(start) > 5*time.Second {
		t.Errorf("2,000,000 members: %v after %d KiB, %v", err, alloc>>10, time.Since(start))
	}
}

// A list given twice would be read in full each time: refused.
func TestDecodeRefusesARepeatedList(t *testing.T) {
	for _, s := range []string{
		`{"schemaVersion":1,"files":[{}],"files":[{}]}`,
		`{"schemaVersion":1,"vms":[],"VMs":[]}`,
		// encoding/json's case folding matches "ſ" (long s) to "s" and
		// "K" (Kelvin) to "k": the same list under another spelling.
		`{"schemaVersion":1,"files":[{}],"fileſ":[{}]}`,
		`{"schemaVersion":1,"ſources":[],"sources":[]}`,
		`{"schemaVersion":1,"licenses":[],"licenses":[]}`,
		`{"schemaVersion":1,"dvSwitches":[],"dvSwitcheſ":[]}`,
	} {
		if _, err := inventory.Decode(strings.NewReader(s)); !errors.Is(err, inventory.ErrTooLarge) {
			t.Errorf("%s: %v", s, err)
		}
	}
}
