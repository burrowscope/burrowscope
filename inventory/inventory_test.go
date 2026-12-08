// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package inventory

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPoweredOn(t *testing.T) {
	for state, want := range map[string]bool{"poweredOn": true, "poweredOff": false, "suspended": false, "": false} {
		if got := (VM{PowerState: state}).PoweredOn(); got != want {
			t.Errorf("%q: %v", state, got)
		}
	}
}

func TestTotalCPUMHz(t *testing.T) {
	if got := (Host{CPUCores: 64, CPUMHz: 2100}).TotalCPUMHz(); got != 134400 {
		t.Errorf("got %d", got)
	}
}

func TestDatastoreProvisionedBytes(t *testing.T) {
	// 100 capacity, 30 free: 70 used, plus 50 promised to thin disks.
	if got := (Datastore{CapacityBytes: 100, FreeBytes: 30, UncommittedBytes: 50}).ProvisionedBytes(); got != 120 {
		t.Errorf("got %d", got)
	}
}

func TestMaskLicenseKey(t *testing.T) {
	for key, want := range map[string]string{
		"ABCDE-12345-FGHIJ-67890-KLMNO": "•••••-KLMNO",
		"ABCDEF":                        "•••••-BCDEF",
		"ABCDE":                         "•••••", // too short to show any of it
		"":                              "•••••",
	} {
		if got := MaskLicenseKey(key); got != want {
			t.Errorf("%q: %q, want %q", key, got, want)
		}
	}
}

// Snapshot.Memory was added without a schema bump: a scan saved before it
// still loads and checks, with the field unknown (nil), and an unknown
// value is not written out.
func TestSnapshotMemoryIsOptional(t *testing.T) {
	old := `{"schemaVersion":1,"vms":[{"name":"vm1","snapshots":[{"name":"s1","powerState":"poweredOn"}]}]}`
	var inv Inventory
	if err := json.Unmarshal([]byte(old), &inv); err != nil {
		t.Fatal(err)
	}
	if err := inv.Check(); err != nil {
		t.Fatalf("older scan: %v", err)
	}
	if m := inv.VMs[0].Snapshots[0].Memory; m != nil {
		t.Errorf("memory = %v, want unknown", *m)
	}
	out, err := json.Marshal(inv.VMs[0].Snapshots[0])
	if err != nil || strings.Contains(string(out), "memory") {
		t.Errorf("unknown memory written: %s %v", out, err)
	}
}
