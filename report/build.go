// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package report

import (
	"math"
	"slices"
	"strconv"
	"time"

	"github.com/burrowscope/burrowscope/inventory"
)

// Build derives the full report from an inventory. now anchors ages
// (snapshot age, uptime, license expiry) so results are reproducible.
func Build(inv *inventory.Inventory, now time.Time) *Report {
	ix := newIndex(inv, now)
	r := &Report{byID: map[string]int{}}
	for i, s := range specs {
		rows := s.build(ix)
		if rows == nil {
			rows = []Row{}
		}
		r.Views = append(r.Views, View{
			ID: s.id, Group: s.group, Label: s.label, Tab: s.tab, Description: s.desc,
			Columns: s.cols, Rows: rows, Collected: !slices.Contains(inv.NotCollected, s.id),
			Note: inv.NotCollectedReasons[s.id],
		})
		r.byID[s.id] = i
	}
	r.Overview = ix.overview()
	return r
}

func (ix *index) overview() Overview {
	inv := ix.inv
	fs := ix.findings()

	var on, off, snaps, oldSnaps, hostsUp, hostsMaint, hostsDown, dsCrit int
	for _, vm := range ix.liveVMs() {
		if vm.PoweredOn() {
			on++
		} else {
			off++
		}
		for _, sn := range vm.Snapshots {
			snaps++
			if days(ix.now, sn.Created) > snapCritDays {
				oldSnaps++
			}
		}
	}
	var eos int
	for _, h := range inv.Hosts {
		if m := esxiMajor(h.Version); m > 0 && m < minSupportedESXiMajor {
			eos++
		}
		switch {
		case h.ConnectionState != "" && h.ConnectionState != "connected":
			hostsDown++
		case h.InMaintenance:
			hostsMaint++
		default:
			hostsUp++
		}
	}
	var dsCap, dsFree int64
	var dsLow, dsUnknown, dsDown int
	// A datastore several vCenters mount (the same URL, such as NFS) is
	// listed once per vCenter in a combined scan, but its space is one.
	spaced := map[string]bool{}
	for _, d := range inv.Datastores {
		if d.URL == "" || !spaced[d.URL] {
			spaced[d.URL] = true
			dsCap += d.CapacityBytes
			dsFree += d.FreeBytes
		}
		if !d.Accessible { // critical in findings (ds-down), whatever capacity it last reported
			dsDown++
		} else if d.CapacityBytes <= 0 { // not reported: not full
			dsUnknown++
		} else if free := pct(float64(d.FreeBytes), float64(d.CapacityBytes)); free < 10 {
			dsCrit++
		} else if free < 15 {
			dsLow++
		}
	}
	var crit, warn, info int
	for _, f := range fs {
		switch f.Severity {
		case ToneCrit:
			crit++
		case ToneWarn:
			warn++
		default:
			info++
		}
	}

	ov := Overview{
		Server:      inv.Source.Server,
		SourceKind:  string(inv.Source.Kind),
		CollectedAt: fmtTime(inv.Source.CollectedAt),
		Duration:    inv.Source.Duration.Round(time.Second).String(),
		Findings:    len(fs),
		Attention:   attention(fs),
		KPIs: []KPI{
			{"Virtual machines", strconv.Itoa(on + off), strconv.Itoa(on) + " on · " + strconv.Itoa(off) + " off or suspended", "vms",
				nonEmpty(Part{"on", on, ToneOK}, Part{"off or suspended", off, ToneMuted})},
			{"ESXi hosts", strconv.Itoa(len(inv.Hosts)), plural(len(inv.Clusters), "cluster", "clusters") + " · " + strconv.Itoa(eos) + " out of support", "hosts",
				nonEmpty(Part{"connected", hostsUp, ToneOK}, Part{"maintenance", hostsMaint, ToneWarn}, Part{"disconnected", hostsDown, ToneCrit})},
			{"Datastores", strconv.Itoa(len(inv.Datastores)), pctString(float64(dsCap-dsFree), float64(dsCap)) + " used · " + strconv.Itoa(dsLow+dsCrit) + " under 15% free", "datastores",
				nonEmpty(Part{"healthy", len(inv.Datastores) - dsLow - dsCrit - dsUnknown - dsDown, ToneOK}, Part{"10–15% free", dsLow, ToneWarn}, Part{"under 10% free", dsCrit, ToneCrit}, Part{"inaccessible", dsDown, ToneCrit}, Part{"capacity unknown", dsUnknown, ToneMuted})},
			{"Snapshots", strconv.Itoa(snaps), strconv.Itoa(oldSnaps) + " older than 30 days", "snapshots",
				nonEmpty(Part{"up to 30 days old", snaps - oldSnaps, ToneOK}, Part{"older", oldSnaps, ToneCrit})},
			{"Findings", strconv.Itoa(len(fs)), strconv.Itoa(crit) + " critical · " + strconv.Itoa(warn) + " warning", "health",
				nonEmpty(Part{"critical", crit, ToneCrit}, Part{"warning", warn, ToneWarn}, Part{"info", info, ToneMuted})},
		},
		Dashboard: ix.dashboard(fs),
	}
	for i := range inv.Clusters {
		c := &inv.Clusters[i]
		key := ix.clusterKeyOf(c)
		t := ix.totals(key)
		ov.Clusters = append(ov.Clusters, Capacity{
			Name:    c.Name,
			Meta:    plural(len(ix.hostsByCl[key]), "host", "hosts") + " · " + plural(t.vms, "VM", "VMs"),
			CPU:     wholePct(float64(t.cpuUsed), float64(t.cpuCap)),
			Memory:  wholePct(float64(t.memUsedMB*mib), float64(t.memBytes)),
			Storage: wholePct(float64(t.dsUsed), float64(t.dsCap)),
		})
	}
	return ov
}

func wholePct(part, whole float64) int {
	return int(math.Round(min(pct(part, whole), 100)))
}
