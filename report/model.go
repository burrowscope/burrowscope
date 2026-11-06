// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package report turns an inventory into the views, row details and
// findings the UI shows. It is pure: no I/O, and the same inventory always
// produces the same report.
package report

// Tone is the status coloring of a cell. The UI maps tones to fixed CSS
// classes; it never uses tone text as markup.
type Tone string

// Tones.
const (
	ToneNone  Tone = ""
	ToneOK    Tone = "ok"
	ToneWarn  Tone = "warn"
	ToneCrit  Tone = "crit"
	ToneMuted Tone = "muted"
)

// Unit says what a cell's Num measures, so exports can write real numbers.
type Unit uint8

// Units. UnitNone means Num is only a sort key (e.g. severity rank).
const (
	UnitNone    Unit = iota
	UnitCount        // plain number
	UnitBytes        // bytes
	UnitMB           // mebibytes
	UnitMHz          // megahertz
	UnitMbps         // megabits per second
	UnitPercent      // 0–100
	UnitRatio        // x : 1
	UnitDays         // whole days
	UnitDate         // Unix seconds
)

// Cell is one table cell.
type Cell struct {
	Text string `json:"t"`
	Tone Tone   `json:"tone,omitempty"`
	// Num, when set, is the value the column sorts by (e.g. bytes for "120 GiB").
	Num *float64 `json:"n,omitempty"`
	// Unit is what Num measures; exports use it, the UI does not need it.
	Unit Unit `json:"-"`
}

// Field is one label/value pair in a detail section.
type Field struct {
	Label string `json:"k"`
	Value string `json:"v"`
	Tone  Tone   `json:"tone,omitempty"`
}

// Section is a block of the row-detail panel: either fields or a small table.
type Section struct {
	Title   string   `json:"title"`
	Fields  []Field  `json:"fields,omitempty"`
	Columns []string `json:"columns,omitempty"`
	Rows    [][]Cell `json:"rows,omitempty"`
	// Empty is shown when a table section has no rows.
	Empty string `json:"empty,omitempty"`
}

// Row is a table row. Its detail panel is built only when asked for
// (Detail), so views stay small: details are most of a view's size, and
// one VM's detail would otherwise be built for every view that lists it.
type Row struct {
	Cells  []Cell `json:"cells"`
	detail func() []Section
}

// Detail is the extra information shown when the row is selected.
func (r Row) Detail() []Section {
	if r.detail == nil {
		return []Section{}
	}
	return r.detail()
}

// View is one of the report's tables.
type View struct {
	ID          string   `json:"id"`
	Group       string   `json:"group"`
	Label       string   `json:"label"`
	Tab         string   `json:"tab"`
	Description string   `json:"description"`
	Columns     []string `json:"columns"`
	Rows        []Row    `json:"rows"`
	Collected   bool     `json:"collected"`
	// Note explains why a view was not collected, when known.
	Note string `json:"note,omitempty"`
}

// Summary is a view without rows, for the sidebar.
type Summary struct {
	ID        string `json:"id"`
	Group     string `json:"group"`
	Label     string `json:"label"`
	Tab       string `json:"tab"`
	Count     int    `json:"count"`
	Collected bool   `json:"collected"`
}

// KPI is a headline number on the overview.
type KPI struct {
	Label string `json:"label"`
	Value string `json:"value"`
	Sub   string `json:"sub"`
	View  string `json:"view"`
	// Parts split Value for the tile's bar (e.g. VMs on / off).
	Parts []Part `json:"parts,omitempty"`
}

// Attention is one grouped finding on the overview.
type Attention struct {
	Severity Tone   `json:"severity"`
	Title    string `json:"title"`
	Sub      string `json:"sub"`
	View     string `json:"view"`
}

// Capacity is a cluster's resource usage, in whole percent.
type Capacity struct {
	Name    string `json:"name"`
	Meta    string `json:"meta"`
	CPU     int    `json:"cpu"`
	Memory  int    `json:"memory"`
	Storage int    `json:"storage"`
}

// Overview is the landing page.
type Overview struct {
	Server      string      `json:"server"`
	SourceKind  string      `json:"sourceKind"`
	CollectedAt string      `json:"collectedAt"`
	Duration    string      `json:"duration"`
	KPIs        []KPI       `json:"kpis"`
	Attention   []Attention `json:"attention"`
	Clusters    []Capacity  `json:"clusters"`
	Findings    int         `json:"findings"`
	Dashboard   Dashboard   `json:"dashboard"`
}

// Report is everything derived from one inventory.
type Report struct {
	Overview Overview
	Views    []View
	byID     map[string]int
}

// View returns the view with the given ID.
func (r *Report) View(id string) (View, bool) {
	i, ok := r.byID[id]
	if !ok {
		return View{}, false
	}
	return r.Views[i], true
}

// RowDetail is the detail panel of row i of the view with the given ID.
func (r *Report) RowDetail(id string, i int) ([]Section, bool) {
	v, ok := r.View(id)
	if !ok || i < 0 || i >= len(v.Rows) {
		return nil, false
	}
	return v.Rows[i].Detail(), true
}

// Summaries lists every view without its rows, in sidebar order.
func (r *Report) Summaries() []Summary {
	out := make([]Summary, len(r.Views))
	for i, v := range r.Views {
		out[i] = Summary{ID: v.ID, Group: v.Group, Label: v.Label, Tab: v.Tab, Count: len(v.Rows), Collected: v.Collected}
	}
	return out
}
