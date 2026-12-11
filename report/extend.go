// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package report

import (
	"time"

	"github.com/burrowscope/burrowscope/inventory"
)

// This file is for editions that add views to a report (see package
// edition). It exposes the building blocks and formatting the built-in
// views use, so added views look the same.

// New is a report of the given Overview and views, for an edition that
// makes a report itself (edition.ReportCombiner). Later views with the ID
// of an earlier one replace it, as with AddView.
func New(overview Overview, views ...View) *Report {
	r := &Report{Overview: overview, byID: make(map[string]int, len(views))}
	for _, v := range views {
		r.AddView(v)
	}
	return r
}

// BuildOverview is Build's Overview alone, without building any view:
// for an edition that makes the views itself (e.g. one per vCenter) and
// only needs the Overview of the whole scan.
func BuildOverview(inv *inventory.Inventory, now time.Time) Overview {
	return newIndex(inv, now).overview()
}

// AddView appends a view; it shows up in the sidebar under its Group.
// A view whose ID already exists replaces it.
func (r *Report) AddView(v View) {
	if v.Rows == nil {
		v.Rows = []Row{}
	}
	if i, ok := r.byID[v.ID]; ok {
		r.Views[i] = v
		return
	}
	r.byID[v.ID] = len(r.Views)
	r.Views = append(r.Views, v)
}

// NewRow is a table row whose detail panel detail builds on demand; nil
// means no detail.
func NewRow(detail func() []Section, cells ...Cell) Row { return row(detail, cells...) }

// Sections returns a detail builder for sections that are already built.
func Sections(secs ...Section) func() []Section { return fixed(secs) }

// Text is a plain cell; empty text shows as a dash.
func Text(s string) Cell { return txt(s) }

// TextTone is a cell with a status color.
func TextTone(s string, t Tone) Cell { return toned(s, t) }

// Fields builds label/value pairs from alternating strings.
func Fields(pairs ...string) []Field { return fields(pairs...) }

// Dash is what an empty value shows as.
const Dash = dash

// The formatting below is the built-in views' own, so added views match.

// FormatTime formats a timestamp ("2006-01-02 15:04 MST").
func FormatTime(t time.Time) string { return fmtTime(t) }

// FormatDate formats a date.
func FormatDate(t time.Time) string { return fmtDate(t) }

// FormatBytes formats a size in binary units.
func FormatBytes(b int64) string { return fmtBytes(b) }

// FormatMB formats a size given in mebibytes.
func FormatMB(mb int64) string { return fmtMB(mb) }

// FormatMHz formats a clock speed.
func FormatMHz(mhz int64) string { return fmtMHz(mhz) }

// FormatLimitMHz formats a CPU limit, where -1 means unlimited.
func FormatLimitMHz(mhz int64) string { return fmtLimitMHz(mhz) }

// FormatLimitMB formats a memory limit, where -1 means unlimited.
func FormatLimitMB(mb int64) string { return fmtLimitMB(mb) }

// YesNo formats a flag as Yes or No.
func YesNo(b bool) string { return yesNo(b) }

// OnOff formats a setting as Enabled or Disabled.
func OnOff(b bool) string { return onOff(b) }

// JoinOr joins values with commas, or gives a dash for none.
func JoinOr(xs []string) string { return joinOr(xs) }

// Percent is part of whole in percent, 0 when whole is 0.
func Percent(part, whole float64) float64 { return pct(part, whole) }

// ClusterName is a VM's or host's cluster, or the standalone label.
func ClusterName(c string) string { return clusterName(c) }

// DRSLabel is a cluster's DRS setting.
func DRSLabel(c *inventory.Cluster) string { return drsLabel(c) }

// EVCMode is a cluster's EVC mode, or Disabled.
func EVCMode(mode string) string { return evc(mode) }

// PowerLabel is a VM's power state as the views show it.
func PowerLabel(state string, template bool) string { return powerCell(state, template).Text }

// ToolsStatus is the VMware Tools state shown for a VM.
func ToolsStatus(vm *inventory.VM) string {
	s, _ := toolsState(vm)
	return s
}
