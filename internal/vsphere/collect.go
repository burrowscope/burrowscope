// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package vsphere

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/vmware/govmomi/fault"
	"github.com/vmware/govmomi/license"
	"github.com/vmware/govmomi/property"
	"github.com/vmware/govmomi/view"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/methods"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"

	"github.com/burrowscope/burrowscope/inventory"
)

type entity struct {
	name   string
	typ    string
	parent *types.ManagedObjectReference
}

// collector holds the lookups built up while one scan runs.
type collector struct {
	c        *vim25.Client
	v        *view.ContainerView
	log      *slog.Logger
	inv      *inventory.Inventory
	entities map[types.ManagedObjectReference]entity
	clusters map[string]string // host moref value -> cluster name
	// clusterRefs is host moref value -> cluster moref value.
	clusterRefs map[string]string
	dsNames     map[string]string // datastore moref value -> name
	lunDS       map[string]string // LUN canonical name -> datastore name
	dvsNames    map[string]string // DVS moref value -> name
	dvpgName    map[string]string // DV port group key -> name
	pools       map[string]string // pool moref value -> path
	browse      []dsBrowse        // datastores to list files on
	// referenced holds every "[ds] path" a VM or template uses, from
	// layoutEx plus config, so unreferenced files can be called orphans.
	referenced map[string]bool
	// ownedDirs holds "[ds] folder" of VMs with no config (inaccessible or
	// orphaned) or no layoutEx: their files are not all known, so nothing
	// directly in the folder is called an orphan.
	ownedDirs map[string]bool
}

// Collect scans the endpoint and returns the inventory. Listing datastore
// files can take many minutes on large datastores, so it is left out and
// returned as a FileScan to run in the background; the inventory marks
// its views as pending. FileScan is nil when there is nothing to list.
func (s *Session) Collect(ctx context.Context, log *slog.Logger) (*inventory.Inventory, *FileScan, error) {
	start := time.Now()
	c := s.client.Client
	v, err := view.NewManager(c).CreateContainerView(ctx, c.ServiceContent.RootFolder, nil, true)
	if err != nil {
		return nil, nil, sessionExpired(fmt.Errorf("create inventory view: %w", err))
	}
	defer func() {
		// Destroy even if ctx was cancelled, so the view does not linger on vCenter.
		cctx, cancel := cleanupContext(ctx)
		defer cancel()
		if err := v.Destroy(cctx); err != nil {
			log.Debug("destroy container view", "err", err)
		}
	}()

	about := c.ServiceContent.About
	col := &collector{
		c: c, v: v, log: log,
		inv: &inventory.Inventory{
			SchemaVersion: inventory.SchemaVersion,
			Source: inventory.Source{
				Kind: inventory.SourceLive, Server: s.server, Username: s.username,
				FullName: about.FullName, Version: about.Version, Build: about.Build,
				APIVersion: about.ApiVersion, APIType: about.ApiType, InstanceID: about.InstanceUuid,
			},
		},
		entities: map[types.ManagedObjectReference]entity{},
		clusters: map[string]string{}, clusterRefs: map[string]string{},
		dsNames:  map[string]string{},
		lunDS:    map[string]string{},
		dvsNames: map[string]string{},
		dvpgName: map[string]string{},
		pools:    map[string]string{},

		referenced: map[string]bool{},
		ownedDirs:  map[string]bool{},
	}

	// Order matters: later steps resolve references collected by earlier ones.
	steps := []struct {
		name string
		run  func(context.Context) error
		// optional sections mark these views not-collected instead of
		// failing the scan; privilege names what the account would need.
		optional  []string
		privilege string
	}{
		{"entities", col.collectEntities, nil, ""},
		{"clusters", col.collectClusters, nil, ""},
		{"datastores", col.collectDatastores, nil, ""},
		{"distributed switches", col.collectDVS, []string{"dvswitch"}, ""},
		{"distributed port groups", col.collectDVPortGroups, []string{"dvport"}, ""},
		{"hosts", col.collectHosts, nil, ""},
		{"resource pools", col.collectPools, []string{"pools"}, ""},
		{"virtual machines", col.collectVMs, nil, ""},
		{"licenses", col.collectLicenses, []string{"licenses"}, "Global → Licenses"},
	}
	for _, st := range steps {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		t := time.Now()
		if err := st.run(ctx); err != nil {
			if st.optional == nil || isNotAuthenticated(err) {
				return nil, nil, sessionExpired(fmt.Errorf("collect %s: %w", st.name, err))
			}
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			log.Warn("skipping section", "section", st.name, "err", err)
			col.skip(st.optional, skipReason(err, st.privilege))
			continue
		}
		log.Debug("collected", "section", st.name, "took", time.Since(t).Round(time.Millisecond))
	}

	col.inv.Source.CollectedAt = time.Now().UTC()
	col.inv.Source.Duration = time.Since(start)
	if len(col.browse) == 0 {
		return col.inv, nil, nil
	}
	col.skip(fileViews, "Datastore files were still being listed when this scan was taken.")
	return col.inv, &FileScan{col: col}, nil
}

// collectEntities loads names and parents of the containers that paths and
// cluster membership are built from.
func (col *collector) collectEntities(ctx context.Context) error {
	var ocs []types.ObjectContent
	kinds := []string{"Folder", "Datacenter", "ComputeResource", "HostSystem", "ResourcePool"}
	if err := col.v.Retrieve(ctx, kinds, []string{"name", "parent"}, &ocs); err != nil {
		return err
	}
	for _, oc := range ocs {
		e := entity{typ: oc.Obj.Type}
		for _, p := range oc.PropSet {
			switch p.Name {
			case "name":
				e.name, _ = p.Val.(string)
			case "parent":
				if ref, ok := p.Val.(types.ManagedObjectReference); ok {
					e.parent = &ref
				}
			}
		}
		col.entities[oc.Obj] = e
	}
	for ref, e := range col.entities {
		if ref.Type == "HostSystem" && e.parent != nil && e.parent.Type == "ClusterComputeResource" {
			col.clusters[ref.Value] = col.entities[*e.parent].name
			col.clusterRefs[ref.Value] = e.parent.Value
		}
	}
	return nil
}

// pageSize is how many objects retrievePages asks vCenter for at a time.
// A variable so tests can make pages small.
var pageSize int32 = 500

// retrievePages reads props of every object of kind in the view, at most
// pageSize objects per request, and hands each page to convert before
// reading the next: only one page of vCenter's answer is held at a time.
func retrievePages[T any](ctx context.Context, v *view.ContainerView, kind string, props []string, convert func([]T)) error {
	c := v.Client()
	pc := property.DefaultCollector(c).Reference()
	res, err := methods.RetrievePropertiesEx(ctx, c, &types.RetrievePropertiesEx{
		This: pc,
		SpecSet: []types.PropertyFilterSpec{{
			ObjectSet: []types.ObjectSpec{{
				Obj: v.Reference(), Skip: types.NewBool(true),
				SelectSet: []types.BaseSelectionSpec{&types.TraversalSpec{Type: v.Reference().Type, Path: "view"}},
			}},
			PropSet: []types.PropertySpec{{Type: kind, PathSet: props}},
		}},
		Options: types.RetrieveOptions{MaxObjects: pageSize},
	})
	if err != nil || res.Returnval == nil {
		return err
	}
	page := res.Returnval
	for {
		var objs []T
		if err := mo.LoadObjectContent(page.Objects, &objs); err != nil {
			cancelRetrieve(ctx, c, pc, page.Token)
			return err
		}
		convert(objs)
		if page.Token == "" {
			return nil
		}
		next, err := methods.ContinueRetrievePropertiesEx(ctx, c, &types.ContinueRetrievePropertiesEx{This: pc, Token: page.Token})
		if err != nil {
			cancelRetrieve(ctx, c, pc, page.Token)
			return err
		}
		page = &next.Returnval
	}
}

// cancelRetrieve lets vCenter drop the rest of a paged answer we won't read.
func cancelRetrieve(ctx context.Context, c *vim25.Client, pc types.ManagedObjectReference, token string) {
	if token == "" {
		return
	}
	cctx, cancel := cleanupContext(ctx)
	defer cancel()
	_, _ = methods.CancelRetrievePropertiesEx(cctx, c, &types.CancelRetrievePropertiesEx{This: pc, Token: token})
}

// cleanupTimeout bounds tidying up on vCenter after a scan was stopped: a
// dead or unreachable vCenter must not hang the caller.
const cleanupTimeout = 10 * time.Second

// cleanupContext is for undoing our own work on vCenter (a view, a task)
// even when ctx was cancelled, but not for longer than cleanupTimeout.
func cleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
}

func (col *collector) skip(views []string, reason string) { markNotCollected(col.inv, views, reason) }

func markNotCollected(inv *inventory.Inventory, views []string, reason string) {
	if inv.NotCollectedReasons == nil {
		inv.NotCollectedReasons = map[string]string{}
	}
	for _, v := range views {
		if !slices.Contains(inv.NotCollected, v) {
			inv.NotCollected = append(inv.NotCollected, v)
		}
		inv.NotCollectedReasons[v] = reason
	}
}

// skipReason explains a skipped section in terms the user can act on.
func skipReason(err error, privilege string) string {
	if fault.Is(err, &types.NoPermission{}) {
		if privilege != "" {
			return "The scan account lacks the vCenter privilege \"" + privilege + "\". Add it to the account's role and rescan."
		}
		return "The scan account does not have permission to read this."
	}
	return "Collection failed: " + err.Error()
}

func (col *collector) name(ref *types.ManagedObjectReference) string {
	if ref == nil {
		return ""
	}
	return col.entities[*ref].name
}

// folderPath renders an inventory path like "DC1/Linux/Web", leaving out the
// root folder and the hidden per-datacenter "vm"/"host" folders.
func (col *collector) folderPath(ref *types.ManagedObjectReference) string {
	var parts []string
	for depth := 0; ref != nil && depth < 64; depth++ {
		e, ok := col.entities[*ref]
		if !ok || *ref == col.c.ServiceContent.RootFolder {
			break
		}
		hidden := e.parent != nil && e.parent.Type == "Datacenter"
		if !hidden {
			parts = append(parts, e.name)
		}
		ref = e.parent
	}
	slices.Reverse(parts)
	return strings.Join(parts, "/")
}

func (col *collector) collectLicenses(ctx context.Context) error {
	list, err := license.NewManager(col.c).List(ctx)
	if err != nil {
		return err
	}
	for _, l := range list {
		lic := inventory.License{
			Name: l.Name, MaskedKey: inventory.MaskLicenseKey(l.LicenseKey), EditionKey: l.EditionKey,
			Used: int(l.Used), Total: int(l.Total), CostUnit: l.CostUnit,
		}
		for _, p := range l.Properties {
			if p.Key == "expirationDate" {
				if t, ok := p.Value.(time.Time); ok {
					lic.Expires = t
				}
			}
		}
		col.inv.Licenses = append(col.inv.Licenses, lic)
	}
	return nil
}

func deref[T any](p *T) T {
	var zero T
	if p == nil {
		return zero
	}
	return *p
}

func derefTime(p *time.Time) time.Time {
	if p == nil {
		return time.Time{}
	}
	return p.UTC()
}

// dsFromPath extracts "ds1" from "[ds1] folder/file.vmdk".
func dsFromPath(p string) string {
	if !strings.HasPrefix(p, "[") {
		return ""
	}
	if i := strings.Index(p, "]"); i > 0 {
		return p[1:i]
	}
	return ""
}

func shares(s *types.SharesInfo) string {
	if s == nil {
		return ""
	}
	if s.Level == types.SharesLevelCustom {
		return fmt.Sprintf("custom (%d)", s.Shares)
	}
	return string(s.Level)
}

func limit(p *int64) int64 {
	if p == nil {
		return -1
	}
	return *p
}
