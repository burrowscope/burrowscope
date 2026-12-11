// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package vsphere

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vmware/govmomi/property"
	"github.com/vmware/govmomi/simulator"
	"github.com/vmware/govmomi/simulator/sim25"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/soap"
	"github.com/vmware/govmomi/vim25/types"

	"github.com/burrowscope/burrowscope/edition"
	"github.com/burrowscope/burrowscope/inventory"
)

var discardLog = slog.New(slog.NewTextHandler(io.Discard, nil))

// startSim runs vcsim's VPX model over HTTPS on loopback. size, if not
// nil, sets object counts before the model is created; adjust, if not nil,
// changes the created objects to give them data vcsim lacks. adjust runs
// before the server starts, so no request can race with it.
func startSim(t *testing.T, size, adjust func(*simulator.Model)) (*simulator.Model, *simulator.Server) {
	t.Helper()
	model := simulator.VPX()
	if size != nil {
		size(model)
	}
	if err := model.Create(); err != nil {
		t.Fatal(err)
	}
	if adjust != nil {
		adjust(model)
	}
	t.Cleanup(model.Remove)
	model.Service.TLS = new(tls.Config) // our client is HTTPS-only
	srv := model.Service.NewServer()
	t.Cleanup(srv.Close)
	return model, srv
}

func connectSim(t *testing.T, srv *simulator.Server) *Session {
	t.Helper()
	ctx := context.Background()
	s, err := Connect(ctx, Credentials{Server: srv.URL.Host, Username: "user", Password: "pass", Fingerprint: Fingerprint(srv.Certificate())})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = s.Logout(ctx) })
	return s
}

// failNth makes the nth call of method on objects of type typ fail with
// fault. The count is kept in the filter, so the rule matches only once and
// vcsim's own rule bookkeeping is never touched by two requests at once.
func failNth(model *simulator.Model, method, typ string, n int64, fault types.BaseMethodFault, also func()) {
	var calls atomic.Int64
	model.Service.AddFaultRule(&simulator.FaultInjectionRule{
		MethodName: method, ObjectType: typ, ObjectName: "*", Probability: 1, Enabled: true,
		FaultType: simulator.FaultTypeCustom, Fault: fault,
		InclusionPropertyFilter: func(mo.Reference) bool {
			if calls.Add(1) != n {
				return false
			}
			if also != nil {
				also()
			}
			return true
		},
	})
}

func TestCollectEnrichedModel(t *testing.T) {
	expires := time.Date(2027, 6, 30, 0, 0, 0, 0, time.UTC)
	_, srv := startSim(t, func(m *simulator.Model) { m.Pool, m.App, m.Datastore = 1, 1, 2 }, func(model *simulator.Model) {
		reg := model.Map()
		for _, o := range reg.All("Datastore") {
			ds := o.(*simulator.Datastore)
			switch ds.Name {
			case "LocalDS_0":
				ds.Summary.Type = "VMFS"
				ds.Info = &types.VmfsDatastoreInfo{Vmfs: &types.HostVmfsVolume{MajorVersion: 6, Extent: []types.HostScsiDiskPartition{{DiskName: "naa.600a"}}}}
			case "LocalDS_1":
				ds.Summary.Type, ds.Summary.Accessible = "NFS41", false
			}
		}
		for _, o := range reg.All("DistributedVirtualSwitch") {
			cfg := o.(*simulator.DistributedVirtualSwitch).Config.(*types.VMwareDVSConfigInfo)
			cfg.MaxMtu = 9000
			cfg.UplinkPortPolicy = &types.DVSNameArrayUplinkPortPolicy{UplinkPortName: []string{"u1", "u2"}}
		}
		for _, o := range reg.All("DistributedVirtualPortgroup") {
			pg := o.(*simulator.DistributedVirtualPortgroup)
			if strings.Contains(pg.Name, "DVUplinks") {
				pg.Config.Uplink = types.NewBool(true)
			}
		}
		lm := reg.Get(*model.ServiceContent.LicenseManager).(*simulator.LicenseManager)
		lm.Licenses = append(lm.Licenses, types.LicenseManagerLicenseInfo{
			LicenseKey: "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE", EditionKey: "esx.enterprisePlus.cpuPackage", Name: "vSphere 8 Enterprise Plus",
			Total: 16, Used: 8, CostUnit: "cpuPackage",
			Properties: []types.KeyAnyValue{{Key: "ProductName", Value: "VMware ESX Server"}, {Key: "expirationDate", Value: expires}},
		})
	})
	s := connectSim(t, srv)
	inv, fs, err := s.Collect(context.Background(), discardLog)
	if err != nil {
		t.Fatal(err)
	}

	ds := map[string]inventory.Datastore{}
	for _, d := range inv.Datastores {
		ds[d.Name] = d
	}
	if d := ds["LocalDS_0"]; d.Type != "VMFS 6" || !slices.Equal(d.Extents, []string{"naa.600a"}) || len(d.Hosts) == 0 || !slices.IsSorted(d.Hosts) {
		t.Errorf("VMFS datastore: %+v", d)
	}
	if d := ds["LocalDS_1"]; d.Type != "NFS 4.1" || d.Accessible {
		t.Errorf("NFS datastore: %+v", d)
	}
	// Only the accessible datastore is listed by the file scan.
	if fs == nil || len(fs.col.browse) != 1 || fs.col.browse[0].name != "LocalDS_0" {
		t.Fatalf("browse list: %+v", fs)
	}

	if len(inv.DVSwitches) != 1 || inv.DVSwitches[0].MTU != 9000 || inv.DVSwitches[0].Uplinks != 2 || inv.DVSwitches[0].PortGroups != 1 {
		t.Errorf("DVS: %+v", inv.DVSwitches)
	}
	if len(inv.DVPortGroups) != 1 || strings.Contains(inv.DVPortGroups[0].Name, "DVUplinks") || inv.DVPortGroups[0].Switch != "DVS0" {
		t.Errorf("uplink port group not left out: %+v", inv.DVPortGroups)
	}

	pools := map[string]string{}
	for _, p := range inv.ResourcePools {
		pools[p.Name] = p.Path
		if p.Cluster != "DC0_C0" || p.CPULimitMHz != -1 || p.CPUShares != "normal" || !p.CPUExpandable {
			t.Errorf("pool %+v", p)
		}
	}
	if pools["DC0_C0_RP1"] != "DC0_C0/DC0_C0_RP1" || pools["DC0_C0_APP0"] != "DC0_C0/DC0_C0_APP0" || len(pools) != 2 {
		t.Errorf("pools (root pools must be left out): %v", pools)
	}
	inPool := 0
	for _, vm := range inv.VMs {
		if vm.ResourcePool == "DC0_C0/DC0_C0_RP1" {
			inPool++
		}
	}
	if inPool == 0 {
		t.Error("no VM placed in the child resource pool")
	}

	var lic *inventory.License
	for i := range inv.Licenses {
		if inv.Licenses[i].EditionKey == "esx.enterprisePlus.cpuPackage" {
			lic = &inv.Licenses[i]
		}
	}
	if lic == nil || !lic.Expires.Equal(expires) || lic.Used != 8 || lic.Total != 16 || strings.Contains(lic.MaskedKey, "AAAAA") {
		t.Errorf("license: %+v", lic)
	}
}

func TestCollectSectionFailures(t *testing.T) {
	model, srv := startSim(t, nil, nil)
	s := connectSim(t, srv)
	ctx := context.Background()
	// Collect reads one section per PropertyCollector call, in step order.
	cases := []struct {
		call     int64
		fatal    string // required section: the scan fails
		skipped  string // optional section: marked not collected
		privText string // what the reason must say
		fault    types.BaseMethodFault
	}{
		{call: 1, fatal: "collect entities", fault: &types.NoPermission{}},
		{call: 2, fatal: "collect clusters", fault: &types.NoPermission{}},
		{call: 3, fatal: "collect datastores", fault: &types.NoPermission{}},
		{call: 4, skipped: "dvswitch", privText: "does not have permission", fault: &types.NoPermission{}},
		{call: 5, skipped: "dvport", privText: "Collection failed", fault: &types.InvalidState{}},
		{call: 6, fatal: "collect hosts", fault: &types.NoPermission{}},
		{call: 7, skipped: "pools", privText: "does not have permission", fault: &types.NoPermission{}},
		{call: 8, fatal: "collect virtual machines", fault: &types.NoPermission{}},
		{call: 9, skipped: "licenses", privText: "Global → Licenses", fault: &types.NoPermission{}},
	}
	for _, c := range cases {
		model.Service.ClearFaultRules()
		failNth(model, "*", "PropertyCollector", c.call, c.fault, nil)
		inv, fs, err := s.Collect(ctx, discardLog)
		if c.fatal != "" {
			if err == nil || !strings.Contains(err.Error(), c.fatal) || inv != nil || fs != nil {
				t.Errorf("call %d: err %v, want %q", c.call, err, c.fatal)
			}
			continue
		}
		if err != nil {
			t.Errorf("call %d: optional %s failed the scan: %v", c.call, c.skipped, err)
			continue
		}
		if !slices.Contains(inv.NotCollected, c.skipped) || !strings.Contains(inv.NotCollectedReasons[c.skipped], c.privText) {
			t.Errorf("call %d: %s not marked: %v %q", c.call, c.skipped, inv.NotCollected, inv.NotCollectedReasons[c.skipped])
		}
		if len(inv.VMs) == 0 || len(inv.Hosts) == 0 {
			t.Errorf("call %d: the rest of the scan is missing", c.call)
		}
	}

	// The session ending during an optional section is the session, not
	// the section: the scan fails as expired.
	model.Service.ClearFaultRules()
	failNth(model, "*", "PropertyCollector", 4, &types.NotAuthenticated{}, nil)
	if _, _, err := s.Collect(ctx, discardLog); !errors.Is(err, edition.ErrSessionExpired) {
		t.Errorf("session ended during an optional section: %v", err)
	}

	// Stopped while an optional section is failing: the scan is abandoned,
	// not reported with a skipped section.
	model.Service.ClearFaultRules()
	stopped, cancel := context.WithCancel(ctx)
	failNth(model, "*", "PropertyCollector", 4, &types.NoPermission{}, cancel)
	if _, _, err := s.Collect(stopped, discardLog); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled during an optional section: %v", err)
	}

	// Stopped between sections: cancelled as the first one is logged done.
	model.Service.ClearFaultRules()
	stopped, cancel = context.WithCancel(ctx)
	if _, _, err := s.Collect(stopped, slog.New(cancelOn{"collected", cancel})); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled between sections: %v", err)
	}

	// The container view cannot be created; one that cannot be destroyed
	// is only logged, the scan still succeeds.
	model.Service.ClearFaultRules()
	failNth(model, "CreateContainerView", "ViewManager", 1, &types.NoPermission{}, nil)
	if _, _, err := s.Collect(ctx, discardLog); err == nil || !strings.Contains(err.Error(), "create inventory view") {
		t.Errorf("view creation failure: %v", err)
	}
	model.Service.ClearFaultRules()
	failNth(model, "DestroyView", "ContainerView", 1, &types.NoPermission{}, nil)
	var logs strings.Builder
	if _, _, err := s.Collect(ctx, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))); err != nil {
		t.Errorf("destroy failure failed the scan: %v", err)
	}
	if !strings.Contains(logs.String(), "destroy container view") {
		t.Error("destroy failure not logged")
	}
	model.Service.ClearFaultRules()
}

func TestFileScanFailures(t *testing.T) {
	model, srv := startSim(t, func(m *simulator.Model) { m.Datastore = 2 }, nil)
	s := connectSim(t, srv)
	ctx := context.Background()
	inv, fs, err := s.Collect(ctx, discardLog)
	if err != nil || fs == nil || len(fs.col.browse) != 2 {
		t.Fatalf("collect: %v, %+v", err, fs)
	}
	denyBrowser := func(browser types.ManagedObjectReference, fault types.BaseMethodFault) {
		model.Service.ClearFaultRules()
		model.Service.AddFaultRule(&simulator.FaultInjectionRule{
			MethodName: "SearchDatastoreSubFolders_Task", ObjectType: "HostDatastoreBrowser", ObjectName: "*", Probability: 1, Enabled: true,
			FaultType: simulator.FaultTypeCustom, Fault: fault,
			InclusionPropertyFilter: func(o mo.Reference) bool { return o.Reference() == browser },
		})
	}

	// One datastore denied: the other's files are listed, nothing pending.
	// The VMs live on LocalDS_0, so deny the other one.
	denied := fs.col.browse[0]
	if denied.name == "LocalDS_0" {
		denied = fs.col.browse[1]
	}
	denyBrowser(denied.browser, &types.NoPermission{})
	got := fs.Run(ctx, inv)
	if slices.Contains(got.NotCollected, "files") || slices.Contains(got.NotCollected, "orphans") || len(got.Files) == 0 {
		t.Errorf("partly denied: %v, %d files", got.NotCollectedReasons, len(got.Files))
	}
	// ... and the denied one is named, so the views can say they are partial.
	if len(got.FilesUnlisted) != 1 || got.FilesUnlisted[0].Datastore != denied.name || !strings.Contains(got.FilesUnlisted[0].Reason, browsePrivilege) {
		t.Errorf("partly denied: unlisted %+v", got.FilesUnlisted)
	}
	for _, f := range got.Files {
		if f.Datastore == denied.name {
			t.Errorf("file listed from the denied datastore: %+v", f)
		}
	}

	// Every datastore failing: the views say why, naming the privilege
	// when it is a permission problem.
	both := func(fault types.BaseMethodFault) {
		model.Service.ClearFaultRules()
		model.Service.AddFaultRule(&simulator.FaultInjectionRule{
			MethodName: "SearchDatastoreSubFolders_Task", ObjectType: "HostDatastoreBrowser", ObjectName: "*", Probability: 1, Enabled: true,
			FaultType: simulator.FaultTypeCustom, Fault: fault,
		})
	}
	for fault, want := range map[types.BaseMethodFault]string{&types.NoPermission{}: browsePrivilege, &types.InvalidState{}: "Collection failed"} {
		both(fault)
		got := (&FileScan{col: oneByOne(fs.col)}).Run(ctx, inv)
		for _, v := range fileViews {
			if !slices.Contains(got.NotCollected, v) || !strings.Contains(got.NotCollectedReasons[v], want) {
				t.Errorf("%T: %s: %v %q", fault, v, got.NotCollected, got.NotCollectedReasons[v])
			}
		}
		if got.Files != nil {
			t.Errorf("%T: files listed: %d", fault, len(got.Files))
		}
	}
	model.Service.ClearFaultRules()

	// Out of time: the views say so.
	late, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancel()
	got = fs.Run(late, inv)
	if got == nil || !strings.Contains(got.NotCollectedReasons["files"], "took too long") {
		t.Errorf("deadline: %+v", got)
	}

	// Nothing to list at all.
	empty := &collector{log: discardLog}
	if files, unlisted, err := empty.collectFiles(ctx); err != nil || files != nil || unlisted != nil {
		t.Errorf("no datastores: %v %v %v", files, unlisted, err)
	}
}

// A datastore that is too slow, or not reached before the listing's time
// is up, doesn't throw away the datastores that were listed: they are kept,
// and the others are named with why.
func TestFileScanKeepsWhatWasListed(t *testing.T) {
	model, srv := startSim(t, func(m *simulator.Model) { m.Datastore = 2 }, nil)
	s := connectSim(t, srv)
	ctx := context.Background()
	inv, fs, err := s.Collect(ctx, discardLog)
	if err != nil || fs == nil || len(fs.col.browse) != 2 {
		t.Fatalf("collect: %v, %+v", err, fs)
	}
	// The VMs live on LocalDS_0; make the other one slow to answer.
	slow := fs.col.browse[0]
	if slow.name == "LocalDS_0" {
		slow = fs.col.browse[1]
	}
	release := make(chan struct{})
	model.Service.AddFaultRule(&simulator.FaultInjectionRule{
		MethodName: "SearchDatastoreSubFolders_Task", ObjectType: "HostDatastoreBrowser", ObjectName: "*", Probability: 1, Enabled: true,
		FaultType: simulator.FaultTypeCustom, Fault: &types.InvalidState{},
		InclusionPropertyFilter: func(o mo.Reference) bool {
			if o.Reference() == slow.browser {
				<-release // never faults: only stalls until the test is done with it
			}
			return false
		},
	})
	// Unstall first (cleanups run last first): the server's Close waits
	// for the stalled requests, and clearing the rules for their lock.
	var once sync.Once
	unstall := func() { once.Do(func() { close(release) }) }
	t.Cleanup(func() { model.Service.ClearFaultRules() })
	t.Cleanup(unstall)

	check := func(what string, got *inventory.Inventory, reason string) {
		t.Helper()
		if got == nil || slices.Contains(got.NotCollected, "files") || len(got.Files) == 0 {
			t.Fatalf("%s: listed files dropped (%v)", what, got != nil && slices.Contains(got.NotCollected, "files"))
		}
		for _, f := range got.Files {
			if f.Datastore == slow.name {
				t.Errorf("%s: file from the slow datastore: %+v", what, f)
			}
		}
		if len(got.FilesUnlisted) != 1 || got.FilesUnlisted[0].Datastore != slow.name || got.FilesUnlisted[0].Reason != reason {
			t.Errorf("%s: unlisted %+v", what, got.FilesUnlisted)
		}
	}

	// Over the limit for one datastore.
	old := browseTimeout
	browseTimeout = 300 * time.Millisecond
	got := fs.Run(ctx, inv)
	browseTimeout = old
	check("slow datastore", got, unlistedSlow)

	// Out of time for the whole listing.
	late, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	got = fs.Run(late, inv)
	check("out of time", got, unlistedNoTime)
	unstall()
}

// An open session is kept alive past vCenter's idle timeout, and once
// vCenter no longer knows a session, a scan says the session expired.
func TestSessionKeptAliveAndExpiry(t *testing.T) {
	old := keepAliveEvery
	keepAliveEvery = 100 * time.Millisecond
	t.Cleanup(func() { keepAliveEvery = old })
	_, srv := startSim(t, nil, nil)
	ctx := context.Background()
	if err := sim25.SetSessionTimeout(ctx, connectSim(t, srv).client.Client, 300*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	s := connectSim(t, srv) // sessions from now on end after 300 ms idle
	time.Sleep(time.Second)
	if _, _, err := s.Collect(ctx, discardLog); err != nil {
		t.Fatalf("scan after idling past the timeout: %v", err)
	}

	// Ended (here by logging it out): the scan says the session expired.
	if err := s.client.Logout(ctx); err != nil {
		t.Fatal(err)
	}
	_, _, err := s.Collect(ctx, discardLog)
	if !errors.Is(err, edition.ErrSessionExpired) {
		t.Errorf("scan with an ended session: %v, want ErrSessionExpired", err)
	}
}

// Logging out doesn't wait for a keep-alive ping stuck on a vCenter that
// stopped answering: it is cancelled, and Logout returns within its own
// context.
func TestLogoutDoesNotWaitForAStuckPing(t *testing.T) {
	old := keepAliveEvery
	keepAliveEvery = 50 * time.Millisecond
	t.Cleanup(func() { keepAliveEvery = old })
	_, srv := startSim(t, nil, nil)

	// A relay to vcsim that swallows everything once stalled.
	var stalled atomic.Bool
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	relay := func(dst, src net.Conn) {
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			if err != nil {
				return
			}
			if !stalled.Load() {
				if _, err := dst.Write(buf[:n]); err != nil {
					return
				}
			}
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", srv.URL.Host)
			if err != nil {
				_ = c.Close()
				continue
			}
			mu.Lock()
			conns = append(conns, c, up)
			mu.Unlock()
			go relay(up, c)
			go relay(c, up)
		}
	}()
	s, err := Connect(t.Context(), Credentials{Server: ln.Addr().String(), Username: "user", Password: "pass", Fingerprint: Fingerprint(srv.Certificate())})
	if err != nil {
		t.Fatal(err)
	}
	stalled.Store(true)
	time.Sleep(300 * time.Millisecond) // a ping is now waiting for an answer
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); _ = s.Logout(ctx) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Logout still waiting for the stuck keep-alive ping")
	}
}

// cancelOn is a log handler that calls cancel when msg is logged.
type cancelOn struct {
	msg    string
	cancel context.CancelFunc
}

func (cancelOn) Enabled(context.Context, slog.Level) bool { return true }
func (c cancelOn) Handle(_ context.Context, r slog.Record) error {
	if r.Message == c.msg {
		c.cancel()
	}
	return nil
}
func (c cancelOn) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c cancelOn) WithGroup(string) slog.Handler      { return c }

// oneByOne returns a copy of col that lists only its first datastore, so a
// fault rule matching every browser is never hit by two requests at once
// (vcsim updates its rule counters under a read lock).
func oneByOne(col *collector) *collector {
	c := *col
	c.browse = col.browse[:1]
	return &c
}

func TestOpenAndScanThroughEdition(t *testing.T) {
	_, srv := startSim(t, nil, nil)
	ctx := context.Background()
	pin := Fingerprint(srv.Certificate())

	for _, cred := range []edition.Credentials{
		{Server: "https://vcsa", Username: "u"},
		{Server: srv.URL.Host, Username: "  "},
		{Server: srv.URL.Host, Username: "u", Fingerprint: "nope"},
	} {
		var ie edition.InputError
		if _, err := Open(ctx, cred, discardLog); !errors.As(err, &ie) {
			t.Errorf("Open(%+v) = %v, want InputError", cred, err)
		}
	}

	// An untrusted certificate comes back with the details to pin it.
	_, err := Open(ctx, edition.Credentials{Server: srv.URL.Host, Username: "user", Password: "pass"}, discardLog)
	var ue *UntrustedCertError
	if !errors.As(err, &ue) {
		t.Fatalf("unpinned Open: %v", err)
	}
	if c := ue.Certificate(); c.Fingerprint != pin || c.Host != "127.0.0.1" || c.Changed || c.Subject == "" || c.NotAfter.IsZero() {
		t.Errorf("certificate: %+v", c)
	}
	var verr x509.UnknownAuthorityError
	if !errors.As(err, &verr) || errors.Unwrap(ue) == nil {
		t.Errorf("reason not unwrapped: %v", errors.Unwrap(ue))
	}

	sess, err := Open(ctx, edition.Credentials{Server: srv.URL.Host, Username: " user ", Password: "pass", Fingerprint: pin}, discardLog)
	if err != nil {
		t.Fatal(err)
	}
	if sess.Server() != srv.URL.Host || sess.(editionSession).sess.Username() != "user" {
		t.Errorf("server %q user %q", sess.Server(), sess.(editionSession).sess.Username())
	}
	inv, files, err := sess.Scan(ctx)
	if err != nil || files == nil || len(inv.VMs) == 0 || inv.Source.Username != "user" {
		t.Fatalf("scan: %v, files %v", err, files != nil)
	}
	if done := files(ctx, inv); done == nil || len(done.Files) == 0 || slices.Contains(done.NotCollected, "files") {
		t.Errorf("file scan through edition: %+v", done)
	}
	if err := sess.Logout(ctx); err != nil {
		t.Errorf("logout: %v", err)
	}
	if _, _, err := sess.Scan(ctx); err == nil {
		t.Error("scan after logout succeeded")
	}
}

func TestEditionScanWithoutFiles(t *testing.T) {
	_, srv := startSim(t, nil, func(model *simulator.Model) {
		for _, o := range model.Map().All("Datastore") {
			o.(*simulator.Datastore).Summary.Accessible = false
		}
	})
	sess, err := Open(context.Background(), edition.Credentials{Server: srv.URL.Host, Username: "user", Password: "pass", Fingerprint: Fingerprint(srv.Certificate())}, discardLog)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Logout(context.Background()) }()
	inv, files, err := sess.Scan(context.Background())
	if err != nil || inv == nil || files != nil || slices.Contains(inv.NotCollected, "files") {
		t.Errorf("no accessible datastores: %v, files %v, pending %v", err, files != nil, inv.NotCollected)
	}
}

func TestConnectInputAndLoginErrors(t *testing.T) {
	model, srv := startSim(t, nil, nil)
	ctx := context.Background()
	pin := Fingerprint(srv.Certificate())
	for _, cred := range []Credentials{
		{Server: "vcsa/sdk", Username: "u"},
		{Server: srv.URL.Host, Username: ""},
		{Server: srv.URL.Host, Username: strings.Repeat("u", maxUsernameLen+1)},
		{Server: srv.URL.Host, Username: "u", Fingerprint: "AB:CD"},
	} {
		if _, err := Connect(ctx, cred); err == nil {
			t.Errorf("Connect(%+v) accepted", cred)
		}
	}
	failNth(model, "Login", "SessionManager", 1, &types.InvalidLogin{}, nil)
	_, err := Connect(ctx, Credentials{Server: srv.URL.Host, Username: "admin", Password: "wrong-pw", Fingerprint: pin})
	if err == nil || !strings.Contains(err.Error(), "log in to "+srv.URL.Host+" as admin") || strings.Contains(err.Error(), "wrong-pw") {
		t.Errorf("login failure: %v", err)
	}
	if plain := errors.New("plain"); !errors.Is(redactURLError(plain), plain) {
		t.Error("non-URL errors must pass through")
	}
}

func TestTrustedCertificateNeedsNoPin(t *testing.T) {
	_, srv := startSim(t, nil, nil)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate()) // httptest's certificate is its own CA, valid for 127.0.0.1
	verifyRoots = pool
	t.Cleanup(func() { verifyRoots = nil })
	ctx := context.Background()
	// A trusted certificate connects without a pin, and a stale pin is not
	// consulted when normal verification passes.
	for _, pin := range []string{"", strings.Repeat("00", 32)} {
		s, err := Connect(ctx, Credentials{Server: srv.URL.Host, Username: "user", Password: "pass", Fingerprint: pin})
		if err != nil {
			t.Fatalf("pin %q: %v", pin, err)
		}
		if s.Server() != srv.URL.Host {
			t.Errorf("server = %q", s.Server())
		}
		_ = s.Logout(ctx)
	}
}

func TestPinnedDialerEdgeCases(t *testing.T) {
	if _, err := pinnedDialer("")(context.Background(), "tcp", "no-port"); err == nil {
		t.Error("address without a port accepted")
	}
	if err := verifyPinned(tls.ConnectionState{}, "h", ""); err == nil {
		t.Error("handshake without a certificate accepted")
	}
}

// Stopping a datastore listing also cancels its task, so the search does
// not keep running on the host after nobody wants the result.
func TestStoppedListingCancelsTask(t *testing.T) {
	// LockHandoff 0: otherwise the delayed task holds a lock that blocks
	// every property read until it finishes.
	simulator.TaskDelay.MethodDelay = map[string]int{"SearchDatastore": 1000, "LockHandoff": 0}
	t.Cleanup(func() { simulator.TaskDelay.MethodDelay = nil })
	_, srv := startSim(t, nil, nil)
	s := connectSim(t, srv)
	ctx := context.Background()
	_, fs, err := s.Collect(ctx, discardLog)
	if err != nil || fs == nil {
		t.Fatalf("collect: %v", err)
	}
	// Stop the scan as soon as the search task has started. vcsim never
	// ends a property wait whose filter is gone, so stopping mid-wait
	// would hang the server's Close.
	stopped, cancel := context.WithCancel(ctx)
	defer cancel()
	c := s.client.Client
	col := *fs.col
	col.c = &vim25.Client{Client: c.Client, ServiceContent: c.ServiceContent, RoundTripper: cancelAfter{c.RoundTripper, "SearchDatastoreSubFolders", cancel}}
	if _, err := col.listDatastore(stopped, col.browse[0]); err == nil {
		t.Fatal("listing should have been stopped")
	}
	var tm mo.TaskManager
	if err := property.DefaultCollector(c).RetrieveOne(ctx, *c.ServiceContent.TaskManager, []string{"recentTask"}, &tm); err != nil {
		t.Fatal(err)
	}
	var tasks []mo.Task
	if err := property.DefaultCollector(c).Retrieve(ctx, tm.RecentTask, []string{"info"}, &tasks); err != nil {
		t.Fatal(err)
	}
	searches := 0
	for _, task := range tasks {
		if strings.HasPrefix(task.Info.Name, "SearchDatastore") {
			searches++
			if !task.Info.Cancelled {
				t.Errorf("search task %s still %s, not cancelled", task.Self.Value, task.Info.State)
			}
		}
	}
	if searches != 1 {
		t.Errorf("found %d search tasks, want 1", searches)
	}
	// vcsim still runs a cancelled task once its delay is over. Wait for
	// that before the cleanup resets TaskDelay, which it reads.
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		tasks = nil
		if err := property.DefaultCollector(c).Retrieve(ctx, tm.RecentTask, []string{"info"}, &tasks); err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(tasks, func(task mo.Task) bool { return task.Info.State != types.TaskInfoStateSuccess }) {
			return
		}
	}
	t.Error("the cancelled task never finished")
}

// cancelAfter calls cancel once a call whose request type contains method
// has returned.
type cancelAfter struct {
	soap.RoundTripper
	method string
	cancel context.CancelFunc
}

func (r cancelAfter) RoundTrip(ctx context.Context, req, res soap.HasFault) error {
	err := r.RoundTripper.RoundTrip(ctx, req, res)
	if strings.Contains(fmt.Sprintf("%T", req), r.method) {
		r.cancel()
	}
	return err
}

// Cleanup on vCenter must outlive a cancelled scan, but not hang forever.
func TestCleanupContext(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	cancel()
	ctx, done := cleanupContext(parent)
	defer done()
	if ctx.Err() != nil {
		t.Error("cleanup context was cancelled with its parent")
	}
	if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > cleanupTimeout {
		t.Errorf("cleanup context deadline %v, %v", dl, ok)
	}
}
