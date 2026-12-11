// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package export writes report views as CSV and Excel files.
package export

import (
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/burrowscope/burrowscope/report"
)

// utf8BOM starts every CSV: without it Excel reads the file in the local
// code page, and "—" or accented names turn into mojibake.
const utf8BOM = "\uFEFF"

// CSV writes one view as CSV, UTF-8 with a byte order mark.
func CSV(w io.Writer, v report.View) error {
	if _, err := io.WriteString(w, utf8BOM); err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	header := v.Header()
	if err := cw.Write(header); err != nil {
		return err
	}
	rec := make([]string, len(header))
	var cells []report.Cell
	for ri := range v.Rows {
		cells = v.RowCells(ri, cells)
		for i, c := range cells {
			rec[i] = csvText(c)
		}
		if err := cw.Write(rec); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// csvText is a cell's CSV text. A cell that is exactly a number (such as
// -5) is written as is, so spreadsheets read it as a number; anything else
// is neutralized.
func csvText(c report.Cell) string {
	if c.Num != nil {
		if _, err := strconv.ParseFloat(c.Text, 64); err == nil {
			return c.Text
		}
	}
	return neutralize(c.Text)
}

// neutralize defuses spreadsheet formula injection: a cell that starts with
// =, +, -, @, tab or CR is evaluated as a formula when the CSV is opened in
// Excel or LibreOffice. VM names and annotations are set by anyone with VM
// edit rights, so they are untrusted. A leading apostrophe forces text.
func neutralize(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// sheetName makes a valid, unique Excel sheet name (max 31 chars, no []:*?/\).
func sheetName(label string, used map[string]bool) string {
	clean := strings.Map(func(r rune) rune {
		if strings.ContainsRune(`[]:*?/\`, r) {
			return ' '
		}
		return r
	}, label)
	clean = strings.TrimSpace(clean)
	if len([]rune(clean)) > 31 {
		clean = string([]rune(clean)[:31])
	}
	name := clean
	for n := 2; used[strings.ToLower(name)]; n++ {
		suffix := fmt.Sprintf(" (%d)", n)
		base := []rune(clean)
		name = string(base[:min(len(base), 31-len(suffix))]) + suffix
	}
	used[strings.ToLower(name)] = true
	return name
}
