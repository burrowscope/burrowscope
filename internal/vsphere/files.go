// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package vsphere

import (
	"context"
	"errors"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vmware/govmomi/fault"
	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/vim25/types"

	"github.com/burrowscope/burrowscope/inventory"
)

const browseWorkers = 4

// browseTimeout bounds listing one datastore. A var so tests can shorten it.
var browseTimeout = 5 * time.Minute

// dsBrowse is a datastore to list files on.
type dsBrowse struct {
	name    string
	kind    string // summary.type: VMFS, NFS, NFS41, vsan, VVOL, PMEM
	browser types.ManagedObjectReference
}

// orphanCheckable reports whether paths on this datastore can be compared
// with the paths VMs report. On vSAN and vVols the browser shows friendly
// folder names while VMs reference object UUIDs, so every file would look
// orphaned; those datastores are listed but not judged.
func (d dsBrowse) orphanCheckable() bool { return d.kind != "vsan" && d.kind != "VVOL" }

var (
	// Snapshot deltas: vm-000001.vmdk, also -000001-sesparse.vmdk descriptors.
	deltaRE = regexp.MustCompile(`-\d{6}\.vmdk$`)
	// Extents the browser lists separately from their descriptor; the
	// descriptor's size already covers them.
	extentRE = regexp.MustCompile(`-(flat|delta|sesparse|rdm|rdmp|s\d{3})\.vmdk$`)
)

// fileViews are the report views filled by a FileScan.
var fileViews = []string{"files", "orphans"}

const browsePrivilege = "Datastore → Browse datastore"

// FileScan lists datastore files after the rest of a scan has been loaded.
type FileScan struct {
	col *collector
}

// Views are the report views that stay pending until Run finishes.
func (f *FileScan) Views() []string { return slices.Clone(fileViews) }

// Run lists the files and returns a copy of inv that has them, or that says
// why they could not be listed. When only some datastores could be listed
// (denied, failed, or out of time), it keeps what was listed and names the
// others in FilesUnlisted. inv itself is not changed. It returns nil when
// ctx is cancelled: the scan was replaced and nobody wants the result.
func (f *FileScan) Run(ctx context.Context, inv *inventory.Inventory) *inventory.Inventory {
	files, unlisted, err := f.col.collectFiles(ctx)
	if errors.Is(ctx.Err(), context.Canceled) {
		return nil
	}
	next := *inv
	next.NotCollected = slices.DeleteFunc(slices.Clone(inv.NotCollected), func(v string) bool { return slices.Contains(fileViews, v) })
	next.NotCollectedReasons = maps.Clone(inv.NotCollectedReasons)
	for _, v := range fileViews {
		delete(next.NotCollectedReasons, v)
	}
	next.Files, next.FilesUnlisted = nil, nil
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		f.col.log.Warn("listing datastore files stopped: took too long")
		markNotCollected(&next, fileViews, "Listing datastore files took too long and was stopped.")
	case err != nil:
		f.col.log.Warn("skipping section", "section", "datastore files", "err", err)
		markNotCollected(&next, fileViews, skipReason(err, browsePrivilege))
	default:
		next.Files, next.FilesUnlisted = files, unlisted
	}
	return &next
}

// Why a datastore was not listed, as FilesUnlisted says it.
const (
	unlistedDenied  = "Permission denied: the scan account lacks \"" + browsePrivilege + "\"."
	unlistedSlow    = "Took longer than 5 minutes to list and was stopped."
	unlistedNoTime  = "Not listed before the time allowed for listing all datastores ran out."
	unlistedFailure = "Listing failed: "
)

// collectFiles lists every file on every accessible datastore and flags
// disks and VM configs that no VM or template references. Datastores that
// could not be listed are returned in unlisted, with why, as long as at
// least one was listed; when none was, err says why (ctx's error when it
// ran out of time). err is ctx's error when ctx was cancelled.
func (col *collector) collectFiles(ctx context.Context) ([]inventory.DatastoreFile, []inventory.UnlistedDatastore, error) {
	type result struct {
		files []inventory.DatastoreFile
		err   error
		i     int // index in col.browse
		took  time.Duration
	}
	start := time.Now()
	col.log.Info("listing datastore files", "datastores", len(col.browse), "parallel", browseWorkers)
	jobs := make(chan int)
	results := make(chan result)
	var wg sync.WaitGroup
	for range min(browseWorkers, max(len(col.browse), 1)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				t := time.Now()
				files, err := col.listDatastore(ctx, col.browse[i])
				results <- result{files, err, i, time.Since(t)}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for i := range col.browse {
			select {
			case jobs <- i:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { wg.Wait(); close(results) }()

	// why holds the reason each datastore was not listed, by index; a
	// listed one has "" and one never reached is missing.
	why := make(map[int]string, len(col.browse))
	var all []inventory.DatastoreFile
	var unlisted []inventory.UnlistedDatastore
	var ok, done, orphans int
	var denied, firstErr error
	for r := range results {
		done++
		ds := col.browse[r.i]
		progress := strconv.Itoa(done) + "/" + strconv.Itoa(len(col.browse))
		if r.err != nil && ctx.Err() != nil {
			// Stopped (quit, disconnect, a newer scan) or out of time. The
			// session may already be logged out, so the error says nothing
			// about this datastore.
			why[r.i] = unlistedNoTime
			continue
		}
		switch {
		case r.err == nil:
			ok++
			why[r.i] = ""
			all = append(all, r.files...)
			for _, f := range r.files {
				if f.Orphan != "" {
					orphans++
				}
			}
			col.log.Info("listed datastore", "datastore", ds.name, "files", len(r.files), "took", r.took.Round(time.Millisecond), "done", progress)
		case fault.Is(r.err, &types.NoPermission{}):
			denied = r.err
			why[r.i] = unlistedDenied
			col.log.Info("datastore not listed: permission denied", "datastore", ds.name, "done", progress)
		case errors.Is(r.err, context.DeadlineExceeded):
			why[r.i] = unlistedSlow
			col.log.Warn("could not list datastore: took too long", "datastore", ds.name, "took", r.took.Round(time.Millisecond), "done", progress)
			firstErr = cmpOr(firstErr, r.err)
		default:
			why[r.i] = unlistedFailure + clipError(r.err.Error())
			col.log.Warn("could not list datastore", "datastore", ds.name, "err", r.err, "took", r.took.Round(time.Millisecond), "done", progress)
			firstErr = cmpOr(firstErr, r.err)
		}
	}
	if stopped := ctx.Err(); stopped != nil && (errors.Is(stopped, context.Canceled) || ok == 0) {
		if errors.Is(stopped, context.Canceled) {
			col.log.Info("listing datastore files stopped", "listed", ok, "total", len(col.browse))
		}
		return nil, nil, stopped
	}
	if ok == 0 && len(col.browse) > 0 {
		// Nothing listed: report the views as not collected, preferring
		// the permission error because it tells the user what to fix.
		return nil, nil, cmpOr(denied, firstErr, errors.New("no datastore could be listed"))
	}
	for i, ds := range col.browse {
		reason, seen := why[i]
		if !seen {
			reason = unlistedNoTime
		}
		if reason != "" {
			unlisted = append(unlisted, inventory.UnlistedDatastore{Datastore: ds.name, Reason: reason})
		}
	}
	if len(unlisted) > 0 {
		col.log.Warn("datastore files are incomplete: some datastores could not be listed", "listed", ok, "unlisted", len(unlisted), "total", len(col.browse))
	}
	slices.SortFunc(all, func(a, b inventory.DatastoreFile) int {
		if c := strings.Compare(a.Datastore, b.Datastore); c != 0 {
			return c
		}
		return strings.Compare(a.Path, b.Path)
	})
	col.log.Info("datastore files ready", "files", len(all), "orphans", orphans, "datastores", ok, "took", time.Since(start).Round(time.Second))
	return all, unlisted, nil
}

// clipError keeps an error's text short enough to store with each
// datastore in a saved scan.
func clipError(s string) string {
	const maxRunes = 300
	if r := []rune(s); len(r) > maxRunes {
		return string(r[:maxRunes-1]) + "…"
	}
	return s
}

func cmpOr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

func (col *collector) listDatastore(ctx context.Context, ds dsBrowse) ([]inventory.DatastoreFile, error) {
	ctx, cancel := context.WithTimeout(ctx, browseTimeout)
	defer cancel()

	b := object.NewHostDatastoreBrowser(col.c, ds.browser)
	task, err := b.SearchDatastoreSubFolders(ctx, "["+ds.name+"]", &types.HostDatastoreBrowserSearchSpec{
		Details:      &types.FileQueryFlags{FileType: true, FileSize: true, Modification: true},
		MatchPattern: []string{"*"}, // required: an empty pattern matches nothing
		// Typed queries first so files come back classified; FileQuery
		// catches everything else (logs, swap, nvram, ...).
		Query: []types.BaseFileQuery{
			&types.VmDiskFileQuery{}, &types.VmConfigFileQuery{}, &types.VmSnapshotFileQuery{},
			&types.VmNvramFileQuery{}, &types.VmLogFileQuery{}, &types.IsoImageFileQuery{},
			&types.FloppyImageFileQuery{}, &types.FolderFileQuery{}, &types.FileQuery{},
		},
	})
	if err != nil {
		return nil, err
	}
	info, err := task.WaitForResultEx(ctx)
	if err != nil {
		if ctx.Err() != nil {
			// Stopped or out of time: the search would otherwise keep
			// running on the host. Cancelling our own task changes nothing
			// in the inventory.
			cctx, cancel := cleanupContext(ctx)
			defer cancel()
			if cerr := task.Cancel(cctx); cerr != nil {
				col.log.Debug("cancel datastore search", "datastore", ds.name, "err", cerr)
			}
		}
		return nil, err
	}
	res, ok := info.Result.(types.ArrayOfHostDatastoreBrowserSearchResults)
	if !ok {
		return nil, nil
	}

	var out []inventory.DatastoreFile
	for _, folder := range res.HostDatastoreBrowserSearchResults {
		dir := strings.TrimSpace(strings.TrimPrefix(folder.FolderPath, "["+ds.name+"]"))
		if hiddenDir(dir) {
			continue
		}
		for _, bf := range folder.File {
			fi := bf.GetFileInfo()
			typ := fileType(bf, fi.Path)
			if typ == "" {
				continue
			}
			rel := strings.TrimPrefix(strings.TrimSuffix(dir, "/")+"/"+fi.Path, "/")
			f := inventory.DatastoreFile{
				Datastore: ds.name, Path: rel, Type: typ, SizeBytes: fi.FileSize, Modified: derefTime(fi.Modification),
			}
			if ds.orphanCheckable() && !libraryItem(rel) && !col.inUse(ds.name, rel) {
				f.Orphan = orphanReason(typ)
			}
			out = append(out, f)
		}
	}
	return out, nil
}

// inUse reports whether a VM claims the file at rel on datastore ds: by
// its path, or by the folder of a VM whose files are unknown.
func (col *collector) inUse(ds, rel string) bool {
	return col.referenced["["+ds+"] "+rel] || col.ownedDirs["["+ds+"] "+path.Dir(rel)]
}

// libraryItem reports whether rel is in a content library's folder
// (contentlib-<id>/<item>/...). Library items belong to the library, not
// to a VM, so they are never orphans.
func libraryItem(rel string) bool {
	return strings.HasPrefix(rel, "contentlib-")
}

// hiddenDir skips vSphere's own housekeeping folders (.vSphere-HA,
// .sdd.sf, .dvsData, .naa.*, .lck-*): they are not VM files.
func hiddenDir(dir string) bool {
	for _, part := range strings.Split(dir, "/") {
		if strings.HasPrefix(part, ".") {
			return true
		}
	}
	return false
}

// fileType classifies a browser result; "" means leave it out.
func fileType(bf types.BaseFileInfo, name string) string {
	switch bf.(type) {
	case *types.FolderFileInfo:
		return ""
	case *types.VmDiskFileInfo:
		if deltaRE.MatchString(name) {
			return "Snapshot delta"
		}
		return "Virtual disk"
	case *types.VmConfigFileInfo:
		return "VM configuration"
	case *types.VmSnapshotFileInfo:
		return "Snapshot state"
	case *types.VmNvramFileInfo:
		return "NVRAM"
	case *types.VmLogFileInfo:
		return "Log"
	case *types.IsoImageFileInfo:
		return "ISO image"
	case *types.FloppyImageFileInfo:
		return "Floppy image"
	}
	if extentRE.MatchString(name) {
		return "" // counted in its descriptor
	}
	switch {
	case strings.HasSuffix(name, ".vswp"):
		return "Swap file"
	case strings.HasSuffix(name, "-ctk.vmdk"):
		return "Change tracking"
	}
	return "Other"
}

// orphanReason is set only for file types whose orphaning wastes space or
// means a lost VM; logs and the like are not worth flagging.
func orphanReason(typ string) string {
	switch typ {
	case "Virtual disk":
		return "Not attached to any VM"
	case "Snapshot delta":
		return "Snapshot delta without a parent VM"
	case "VM configuration":
		return "VM not in inventory"
	}
	return ""
}
