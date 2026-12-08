// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package vsphere

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/vmware/govmomi/simulator"
	"github.com/vmware/govmomi/vim25/soap"
	"github.com/vmware/govmomi/vim25/types"

	"github.com/burrowscope/burrowscope/inventory"
)

func TestParseServer(t *testing.T) {
	good := map[string]string{
		"vcsa01.lab.local":      "vcsa01.lab.local",
		"vcsa01.lab.local:8443": "vcsa01.lab.local:8443",
		"10.0.0.5":              "10.0.0.5",
		"[fe80::1]:443":         "[fe80::1]:443",
	}
	good["\tvcsa01.lab.local\n"] = "vcsa01.lab.local" // surrounding whitespace is trimmed
	for in, host := range good {
		u, err := ParseServer(in)
		if err != nil {
			t.Errorf("ParseServer(%q) error: %v", in, err)
			continue
		}
		if u.Host != host || u.Path != "/sdk" || u.Scheme != "https" {
			t.Errorf("ParseServer(%q) = %s", in, u)
		}
	}
	bad := []string{
		"", "https://vcsa", "vcsa/sdk", "user:pw@vcsa", "vcsa?x=1", "vcsa#frag", "vcsa:0", "vcsa:70000",
		"vcsa:abc", "-bad.example", "bad_host.example", "a b", "vcsa\n.example", "evil.com\\@good.com",
		strings.Repeat("a", 64) + ".example",
	}
	for _, in := range bad {
		if _, err := ParseServer(in); err == nil {
			t.Errorf("ParseServer(%q) accepted, want error", in)
		}
	}
}

func TestCollectAgainstSimulator(t *testing.T) {
	model := simulator.VPX()
	defer model.Remove()
	if err := model.Create(); err != nil {
		t.Fatal(err)
	}
	model.Service.TLS = new(tls.Config) // our client is HTTPS-only
	srv := model.Service.NewServer()
	defer srv.Close()

	ctx := context.Background()
	s, err := Connect(ctx, Credentials{Server: srv.URL.Host, Username: "user", Password: "pass", Fingerprint: Fingerprint(srv.Certificate())})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = s.Logout(ctx) }()

	inv, _, err := s.Collect(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(inv.VMs) == 0 || len(inv.Hosts) == 0 || len(inv.Datastores) == 0 || len(inv.Clusters) == 0 {
		t.Fatalf("empty inventory: %d VMs, %d hosts, %d datastores, %d clusters",
			len(inv.VMs), len(inv.Hosts), len(inv.Datastores), len(inv.Clusters))
	}
	if inv.Source.Kind != "live" || inv.Source.Server != srv.URL.Host {
		t.Errorf("source = %+v", inv.Source)
	}
	for _, vm := range inv.VMs {
		if vm.Host == "" || vm.VCPU == 0 || vm.MemoryMB == 0 {
			t.Errorf("VM %q missing basics: host=%q vcpu=%d mem=%d", vm.Name, vm.Host, vm.VCPU, vm.MemoryMB)
		}
	}
	clusterRefs := map[string]string{} // cluster MoRef -> name
	for _, c := range inv.Clusters {
		clusterRefs[c.MoRef] = c.Name
	}
	clustered := 0
	for _, h := range inv.Hosts {
		if h.Version == "" || h.CPUCores == 0 {
			t.Errorf("host %q missing basics: %+v", h.Name, h)
		}
		// A clustered host names its cluster by reference too, and it is
		// the cluster of that name.
		if h.Cluster != "" {
			clustered++
			if name, ok := clusterRefs[h.ClusterMoRef]; !ok || name != h.Cluster {
				t.Errorf("host %q: cluster %q, reference %q", h.Name, h.Cluster, h.ClusterMoRef)
			}
		} else if h.ClusterMoRef != "" {
			t.Errorf("standalone host %q has a cluster reference %q", h.Name, h.ClusterMoRef)
		}
	}
	if clustered == 0 {
		t.Error("the simulator should have clustered hosts")
	}
}

func TestConnectErrorHidesPassword(t *testing.T) {
	_, err := Connect(context.Background(), Credentials{Server: "127.0.0.1:1", Username: "u", Password: "s3cret-pw"})
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "s3cret-pw") {
		t.Errorf("error leaks password: %v", err)
	}
}

func TestWWN(t *testing.T) {
	if got := wwn(0x2100_0024_ff3a_1101); got != "21:00:00:24:ff:3a:11:01" {
		t.Errorf("wwn = %q", got)
	}
}

func TestCollectFilesAndOrphans(t *testing.T) {
	model := simulator.VPX()
	defer model.Remove()
	if err := model.Create(); err != nil {
		t.Fatal(err)
	}
	model.Service.TLS = new(tls.Config)
	srv := model.Service.NewServer()
	defer srv.Close()

	ctx := context.Background()
	s, err := Connect(ctx, Credentials{Server: srv.URL.Host, Username: "user", Password: "pass", Fingerprint: Fingerprint(srv.Certificate())})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Logout(ctx) }()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	// vcsim keeps each datastore in a local directory (its URL).
	first, _, err := s.Collect(ctx, log)
	if err != nil {
		t.Fatal(err)
	}
	ds := first.Datastores[0]
	plant := map[string]string{
		"stray/stray.vmdk":        "Not attached to any VM",
		"stray/stray-000001.vmdk": "Snapshot delta without a parent VM",
		"lost-vm/lost-vm.vmx":     "VM not in inventory",
		"lost-vm/vmware.log":      "", // listed, but logs are never called orphans
		"iso/tools.iso":           "",
		// Content library items belong to the library, not to a VM.
		"contentlib-5c1f/0a9e/disk-0.vmdk": "",
		"contentlib-5c1f/0a9e/item.ovf":    "",
		".vSphere-HA/fdm.vmdk":             "-", // housekeeping folder: not listed at all
		"stray/stray-flat.vmdk":            "-", // extent: counted in its descriptor
	}
	for rel := range plant {
		p := filepath.Join(ds.URL, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Files are listed after the scan, by FileScan; until then the views
	// are marked pending, and Run returns a copy without touching inv.
	scanned, fs, err := s.Collect(ctx, log)
	if err != nil || fs == nil {
		t.Fatalf("collect: %v, file scan %v", err, fs)
	}
	if !slices.Contains(scanned.NotCollected, "files") || len(scanned.Files) != 0 {
		t.Fatalf("files should be pending: %v %d", scanned.NotCollected, len(scanned.Files))
	}
	inv := fs.Run(ctx, scanned)
	if slices.Contains(inv.NotCollected, "files") || slices.Contains(inv.NotCollected, "orphans") {
		t.Fatalf("files not collected: %v", inv.NotCollectedReasons)
	}
	if !slices.Contains(scanned.NotCollected, "files") || len(scanned.Files) != 0 {
		t.Error("Run changed the inventory it was given")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if fs.Run(cancelled, scanned) != nil {
		t.Error("a cancelled file scan must return nil")
	}
	got := map[string]inventory.DatastoreFile{}
	for _, f := range inv.Files {
		if f.Datastore == ds.Name {
			got[f.Path] = f
		}
	}
	for rel, reason := range plant {
		f, listed := got[rel]
		switch {
		case reason == "-" && listed:
			t.Errorf("%s should not be listed", rel)
		case reason != "-" && !listed:
			t.Errorf("%s not listed", rel)
		case reason != "-" && f.Orphan != reason:
			t.Errorf("%s orphan = %q, want %q", rel, f.Orphan, reason)
		}
	}
	// Files the simulator's own VMs use must be listed and not be orphans.
	checked := 0
	for _, vm := range inv.VMs {
		if f, ok := got[strings.TrimPrefix(vm.VMXPath, "["+ds.Name+"] ")]; ok {
			checked++
			if f.Orphan != "" {
				t.Errorf("in-use %s flagged orphan: %q", vm.VMXPath, f.Orphan)
			}
		}
	}
	if checked == 0 {
		t.Error("no in-use VM files were listed, so the orphan check proved nothing")
	}
}

// Quit and Disconnect cancel the file scan, then log out while datastore
// listings may still be in flight. Those failures are the stop, not
// problems with the datastores, so they must not be logged as warnings.
func TestStoppedFileScanLogsNoWarnings(t *testing.T) {
	model := simulator.VPX()
	defer model.Remove()
	if err := model.Create(); err != nil {
		t.Fatal(err)
	}
	model.Service.TLS = new(tls.Config)
	srv := model.Service.NewServer()
	defer srv.Close()

	ctx := context.Background()
	s, err := Connect(ctx, Credentials{Server: srv.URL.Host, Username: "user", Password: "pass", Fingerprint: Fingerprint(srv.Certificate())})
	if err != nil {
		t.Fatal(err)
	}
	var logs strings.Builder
	log := slog.New(slog.NewTextHandler(&logs, nil))
	scanned, fs, err := s.Collect(ctx, log)
	if err != nil || fs == nil {
		t.Fatalf("collect: %v, file scan %v", err, fs)
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.Logout(ctx); err != nil {
		t.Fatal(err)
	}
	logs.Reset()
	// Whether a listing starts before Run sees the cancel is random, so
	// repeat to make sure some do.
	for range 20 {
		if fs.Run(stopped, scanned) != nil {
			t.Fatal("a stopped file scan must return nil")
		}
	}
	if strings.Contains(logs.String(), "level=WARN") {
		t.Errorf("stopping the file scan logged warnings:\n%s", logs.String())
	}
}

func TestSkipReasonNamesThePrivilege(t *testing.T) {
	err := soap.WrapVimFault(&types.NoPermission{})
	if got := skipReason(err, "Datastore → Browse datastore"); !strings.Contains(got, "Datastore → Browse datastore") {
		t.Errorf("reason = %q", got)
	}
	if got := skipReason(errors.New("boom"), "x"); !strings.Contains(got, "boom") {
		t.Errorf("reason = %q", got)
	}
}

func TestFileType(t *testing.T) {
	cases := map[string]struct {
		info types.BaseFileInfo
		want string
	}{
		"web-01.vmdk":          {&types.VmDiskFileInfo{}, "Virtual disk"},
		"web-01-000002.vmdk":   {&types.VmDiskFileInfo{}, "Snapshot delta"},
		"web-01-flat.vmdk":     {&types.FileInfo{}, ""},
		"web-01-sesparse.vmdk": {&types.FileInfo{}, ""},
		"web-01-ctk.vmdk":      {&types.FileInfo{}, "Change tracking"},
		"web-01-a1b2.vswp":     {&types.FileInfo{}, "Swap file"},
		"web-01.vmsd":          {&types.FileInfo{}, "Other"},
		"sub":                  {&types.FolderFileInfo{}, ""},
	}
	for name, c := range cases {
		if got := fileType(c.info, name); got != c.want {
			t.Errorf("fileType(%s) = %q, want %q", name, got, c.want)
		}
	}
}
