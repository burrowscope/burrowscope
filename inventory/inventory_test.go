// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package inventory

import "testing"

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
