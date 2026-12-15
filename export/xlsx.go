// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package export

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/burrowscope/burrowscope/report"
)

// XLSX writes every view of the report to one workbook, a sheet per view.
//
// This is a deliberately small SpreadsheetML writer instead of a full
// spreadsheet library: BurrowScope only writes workbooks, never reads them.
// Every cell is either an inline string or a number formatted by this
// package, so the file cannot contain a formula.
//
// Columns whose cells carry a unit (see report.Unit) are written as real
// numbers in one unit per column, e.g. sizes in GiB, so they can be summed
// and charted. Text in such a column ("Unlimited", "—") stays text.
func XLSX(w io.Writer, r *report.Report) error {
	zw := zip.NewWriter(w)
	used := map[string]bool{}
	names := make([]string, len(r.Views))
	views := make([]report.View, len(r.Views))
	for i, v := range r.Views {
		names[i] = sheetName(v.Label, used)
		views[i] = fitSheet(v)
	}

	parts := []struct {
		name string
		body func(io.Writer) error
	}{
		{"[Content_Types].xml", func(w io.Writer) error { return contentTypes(w, len(names)) }},
		{"_rels/.rels", staticPart(rootRels)},
		{"xl/workbook.xml", func(w io.Writer) error { return workbook(w, names, views) }},
		{"xl/_rels/workbook.xml.rels", func(w io.Writer) error { return workbookRels(w, len(names)) }},
		{"xl/styles.xml", staticPart(styles)},
	}
	for i, v := range views {
		parts = append(parts, struct {
			name string
			body func(io.Writer) error
		}{fmt.Sprintf("xl/worksheets/sheet%d.xml", i+1), func(w io.Writer) error { return worksheet(w, v) }})
	}
	for _, p := range parts {
		f, err := zw.Create(p.name)
		if err != nil {
			return err
		}
		if err := p.body(f); err != nil {
			return fmt.Errorf("%s: %w", p.name, err)
		}
	}
	return zw.Close()
}

func staticPart(s string) func(io.Writer) error {
	return func(w io.Writer) error {
		_, err := io.WriteString(w, s)
		return err
	}
}

const xmlHeader = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + "\n"

const rootRels = xmlHeader + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
	`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>` +
	`</Relationships>`

// Cell styles, by index into cellXfs below.
const (
	styleText    = 0
	styleHeader  = 1
	styleInteger = 2 // #,##0
	styleDecimal = 3 // #,##0.00
	stylePercent = 4 // 0.0%: whole percents would round 9.6% free up to 10%
	styleDate    = 5 // yyyy-mm-dd
	styleRatio   = 6 // 0.0
)

const styles = xmlHeader + `<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">` +
	`<numFmts count="3"><numFmt numFmtId="164" formatCode="yyyy\-mm\-dd"/><numFmt numFmtId="165" formatCode="0.0"/><numFmt numFmtId="166" formatCode="0.0%"/></numFmts>` +
	`<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>` +
	`<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>` +
	`<fill><patternFill patternType="solid"><fgColor rgb="FFE8ECE9"/><bgColor indexed="64"/></patternFill></fill></fills>` +
	`<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>` +
	`<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>` +
	`<cellXfs count="7"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>` +
	`<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/>` +
	`<xf numFmtId="3" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>` +
	`<xf numFmtId="4" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>` +
	`<xf numFmtId="166" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>` +
	`<xf numFmtId="164" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>` +
	`<xf numFmtId="165" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/></cellXfs>` +
	`<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>` +
	`</styleSheet>`

func contentTypes(w io.Writer, sheets int) error {
	var b strings.Builder
	b.WriteString(xmlHeader + `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
		`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
		`<Default Extension="xml" ContentType="application/xml"/>` +
		`<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>` +
		`<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>`)
	for i := 1; i <= sheets; i++ {
		fmt.Fprintf(&b, `<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`, i)
	}
	b.WriteString(`</Types>`)
	_, err := io.WriteString(w, b.String())
	return err
}

func workbook(w io.Writer, names []string, views []report.View) error {
	var b strings.Builder
	b.WriteString(xmlHeader + `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" ` +
		`xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>`)
	for i, n := range names {
		fmt.Fprintf(&b, `<sheet name="%s" sheetId="%d" r:id="rId%d"/>`, esc(n), i+1, i+1)
	}
	b.WriteString(`</sheets><definedNames>`)
	for i, n := range names {
		// Excel expects a hidden _FilterDatabase name for each sheet's auto-filter.
		quoted := "'" + strings.ReplaceAll(n, "'", "''") + "'"
		fmt.Fprintf(&b, `<definedName name="_xlnm._FilterDatabase" localSheetId="%d" hidden="1">%s!%s</definedName>`,
			i, esc(quoted), absRange(views[i]))
	}
	b.WriteString(`</definedNames></workbook>`)
	_, err := io.WriteString(w, b.String())
	return err
}

func workbookRels(w io.Writer, sheets int) error {
	var b strings.Builder
	b.WriteString(xmlHeader + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`)
	for i := 1; i <= sheets; i++ {
		fmt.Fprintf(&b, `<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet%d.xml"/>`, i, i)
	}
	fmt.Fprintf(&b, `<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>`, sheets+1)
	b.WriteString(`</Relationships>`)
	_, err := io.WriteString(w, b.String())
	return err
}

// numeric describes how one unit is written: converted value, style, and
// the suffix added to the column header.
type numeric struct {
	convert func(report.Cell) float64
	style   int
	suffix  string
}

const excelEpochDays = 25569 // days from 1899-12-30 (Excel day 0) to 1970-01-01

var units = map[report.Unit]numeric{
	report.UnitCount:   {func(c report.Cell) float64 { return *c.Num }, styleInteger, ""},
	report.UnitBytes:   {func(c report.Cell) float64 { return *c.Num / (1 << 30) }, styleDecimal, " (GiB)"},
	report.UnitMB:      {func(c report.Cell) float64 { return *c.Num / (1 << 10) }, styleDecimal, " (GiB)"},
	report.UnitMHz:     {func(c report.Cell) float64 { return *c.Num }, styleInteger, " (MHz)"},
	report.UnitMbps:    {func(c report.Cell) float64 { return *c.Num }, styleInteger, " (Mb/s)"},
	report.UnitPercent: {func(c report.Cell) float64 { return *c.Num / 100 }, stylePercent, ""},
	report.UnitRatio:   {func(c report.Cell) float64 { return *c.Num }, styleRatio, ""},
	report.UnitDays:    {func(c report.Cell) float64 { return *c.Num }, styleInteger, " (days)"},
	// Excel dates have no zone: write the wall-clock time in the cell's own zone.
	report.UnitDate: {func(c report.Cell) float64 { return (*c.Num+float64(c.Offset))/86400 + excelEpochDays }, styleDate, ""},
}

// columnUnits picks each column's unit: the one unit its numeric cells
// share, or UnitNone (all text) when there is none or they disagree.
func columnUnits(v report.View) []report.Unit {
	n := len(v.Header())
	out := make([]report.Unit, n)
	var cells []report.Cell
	for i := range n {
		var u report.Unit
		for ri := range v.Rows {
			cells = v.RowCells(ri, cells)
			c := cells[i]
			if c.Num == nil || c.Unit == report.UnitNone {
				continue
			}
			if u == report.UnitNone {
				u = c.Unit
			} else if u != c.Unit {
				u = report.UnitNone
				break
			}
		}
		if _, ok := units[u]; ok {
			out[i] = u
		}
	}
	return out
}

func worksheet(w io.Writer, v report.View) error {
	colUnits := columnUnits(v)
	header := slices.Clone(v.Header())
	for i, c := range header {
		header[i] = c + units[colUnits[i]].suffix
	}
	var cells []report.Cell

	var b bytes.Buffer
	b.WriteString(xmlHeader + `<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">`)
	b.WriteString(`<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>`)
	if len(header) > 0 {
		b.WriteString(`<cols>`)
		for i, c := range header {
			width := len(c)
			for ri := range v.Rows {
				cells = v.RowCells(ri, cells)
				width = max(width, min(len([]rune(cells[i].Text)), 60))
			}
			fmt.Fprintf(&b, `<col min="%d" max="%d" width="%d" customWidth="1"/>`, i+1, i+1, width+2)
		}
		b.WriteString(`</cols>`)
	}
	b.WriteString(`<sheetData>`)
	b.WriteString(`<row r="1">`)
	for i, h := range header {
		writeText(&b, cellRef(i, 1), h, styleHeader)
	}
	b.WriteString(`</row>`)
	for ri := range v.Rows {
		n := ri + 2
		fmt.Fprintf(&b, `<row r="%d">`, n)
		cells = v.RowCells(ri, cells)
		for i, c := range cells {
			u := report.UnitNone // a note row wider than the columns has none
			if i < len(colUnits) {
				u = colUnits[i]
			}
			if spec, ok := units[u]; ok && c.Num != nil && c.Unit == u {
				if val := spec.convert(c); !math.IsNaN(val) && !math.IsInf(val, 0) {
					fmt.Fprintf(&b, `<c r="%s" s="%d"><v>%s</v></c>`, cellRef(i, n), spec.style, strconv.FormatFloat(val, 'f', -1, 64))
					continue
				}
			}
			writeText(&b, cellRef(i, n), c.Text, styleText)
		}
		b.WriteString(`</row>`)
	}
	b.WriteString(`</sheetData>`)
	if len(header) > 0 {
		fmt.Fprintf(&b, `<autoFilter ref="A1:%s%d"/>`, column(len(header)), len(v.Rows)+1)
	}
	b.WriteString(`</worksheet>`)
	_, err := w.Write(b.Bytes())
	return err
}

// Excel's limits. Past them it reports the file as corrupt.
const maxCellChars = 32_767 // UTF-16 code units per cell

var maxSheetRows = 1_048_576 // including the header row; a var for tests

// fitSheet keeps a view within Excel's row limit: the rows that do not fit
// are replaced by one row saying how many were left out. A partial view
// (report.View.Partial) ends with a row saying so, since a workbook has no
// other place for it.
func fitSheet(v report.View) report.View {
	var notes []string
	if v.Partial != "" {
		notes = append(notes, v.Partial)
	}
	if len(v.Rows)+len(notes)+1 > maxSheetRows {
		keep := maxSheetRows - 2 - len(notes) // header and the notes
		notes = append([]string{strconv.Itoa(len(v.Rows)-keep) + " more rows not shown: Excel allows " +
			strconv.Itoa(maxSheetRows) + " rows per sheet. Export this view as CSV to get every row."}, notes...)
		v.Rows = v.Rows[:keep:keep]
	}
	if len(notes) == 0 {
		return v
	}
	rows := len(v.Rows)
	v.Rows = v.Rows[:rows:rows]
	if v.Lead == nil {
		for _, text := range notes {
			cells := make([]report.Cell, max(len(v.Columns), 1))
			cells[0].Text = text
			v.Rows = append(v.Rows, report.Row{Cells: cells})
		}
		return v
	}
	// With a lead (report.Lead) the first column is the lead's: each note
	// is a run of its own there, its row's own cells empty.
	lead := &report.Lead{Column: v.Lead.Column}
	for k, start := range v.Lead.Starts {
		if start < rows && k < len(v.Lead.Values) {
			lead.Starts, lead.Values = append(lead.Starts, start), append(lead.Values, v.Lead.Values[k])
		}
	}
	for j, text := range notes {
		lead.Starts, lead.Values = append(lead.Starts, rows+j), append(lead.Values, report.Cell{Text: text})
		v.Rows = append(v.Rows, report.Row{Cells: make([]report.Cell, len(v.Columns))})
	}
	v.Lead = lead
	return v
}

// clip shortens text that does not fit in one Excel cell, ending it with "…".
func clip(s string) string {
	units := 0
	for _, r := range s {
		units += utf16.RuneLen(r)
	}
	if units <= maxCellChars {
		return s
	}
	units = 0
	for i, r := range s {
		if units += utf16.RuneLen(r); units > maxCellChars-1 {
			return s[:i] + "…"
		}
	}
	return s
}

func cellRef(col, row int) string { return column(col+1) + strconv.Itoa(row) }

func writeText(b *bytes.Buffer, ref, text string, style int) {
	fmt.Fprintf(b, `<c r="%s" t="inlineStr"`, ref)
	if style != styleText {
		fmt.Fprintf(b, ` s="%d"`, style)
	}
	b.WriteString(`><is><t xml:space="preserve">`)
	b.WriteString(esc(clip(text)))
	b.WriteString(`</t></is></c>`)
}

// esc escapes text for XML. Characters XML cannot carry at all (most
// control characters) become U+FFFD instead of corrupting the file.
func esc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s)) // writing to a strings.Builder cannot fail
	return b.String()
}

const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

// column converts a 1-based index to a column name: 1 → A, 27 → AA.
func column(n int) string {
	var s []byte
	for n > 0 {
		n--
		s = append([]byte{letters[n%26]}, s...)
		n /= 26
	}
	return string(s)
}

func absRange(v report.View) string {
	return "$A$1:$" + column(max(len(v.Header()), 1)) + "$" + strconv.Itoa(len(v.Rows)+1)
}
