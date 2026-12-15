// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package export

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"errors"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/burrowscope/burrowscope/demo"
	"github.com/burrowscope/burrowscope/report"
)

func TestCSVNeutralizesFormulas(t *testing.T) {
	v := report.View{
		Columns: []string{"Name", "Note"},
		Rows: []report.Row{
			{Cells: []report.Cell{{Text: `=HYPERLINK("http://evil","x")`}, {Text: "+1+1"}}},
			{Cells: []report.Cell{{Text: "@SUM(A1)"}, {Text: "-2"}}},
			{Cells: []report.Cell{{Text: "web-01"}, {Text: "a=b"}}},
		},
	}
	var buf bytes.Buffer
	if err := CSV(&buf, v); err != nil {
		t.Fatal(err)
	}
	recs, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(buf.String(), utf8BOM))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"Name", "Note"}, {`'=HYPERLINK("http://evil","x")`, "'+1+1"}, {"'@SUM(A1)", "'-2"}, {"web-01", "a=b"}}
	for i := range want {
		for j := range want[i] {
			if recs[i][j] != want[i][j] {
				t.Errorf("row %d col %d = %q, want %q", i, j, recs[i][j], want[i][j])
			}
		}
	}
}

func TestXLSXIsWellFormedAndHasNoFormulas(t *testing.T) {
	now := time.Date(2026, 10, 30, 0, 0, 0, 0, time.UTC)
	inv := demo.Inventory(now)
	inv.VMs[0].Name = "=cmd|' /C calc'!A0"
	inv.VMs[0].Annotation = "ctrl\x01chars <b>&amp; \"quotes\""
	r := report.Build(inv, now)

	var buf bytes.Buffer
	if err := XLSX(&buf, r); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	sheets := 0
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(rc)
		_ = rc.Close()
		dec := xml.NewDecoder(bytes.NewReader(data))
		for {
			tok, err := dec.Token()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatalf("%s is not well-formed XML: %v", f.Name, err)
			}
			if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "f" {
				t.Errorf("%s contains a formula element", f.Name)
			}
		}
		if strings.HasPrefix(f.Name, "xl/worksheets/sheet") {
			sheets++
		}
		if f.Name == "xl/worksheets/sheet1.xml" && !bytes.Contains(data, []byte(`<t xml:space="preserve">=cmd|&#39; /C calc&#39;!A0</t>`)) {
			t.Errorf("VM name not stored as a literal inline string")
		}
	}
	if sheets != len(r.Views) {
		t.Errorf("got %d sheets, want %d", sheets, len(r.Views))
	}
}

func TestColumn(t *testing.T) {
	for n, want := range map[int]string{1: "A", 26: "Z", 27: "AA", 52: "AZ", 703: "AAA"} {
		if got := column(n); got != want {
			t.Errorf("column(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestSheetName(t *testing.T) {
	used := map[string]bool{}
	if got := sheetName("Connected CD/DVD & USB", used); got != "Connected CD DVD & USB" {
		t.Errorf("got %q", got)
	}
	a := sheetName("A very long view label that exceeds the limit", used)
	b := sheetName("A very long view label that exceeds the limit", used)
	if len([]rune(a)) > 31 || len([]rune(b)) > 31 || a == b {
		t.Errorf("names %q / %q not unique within 31 chars", a, b)
	}
}

func f(v float64) *float64 { return &v }

func TestXLSXWritesNumbersPerColumnUnit(t *testing.T) {
	jan1 := float64(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Unix())
	v := report.View{
		Label:   "Sample",
		Columns: []string{"Name", "Capacity", "Free %", "Created", "Limit", "Mixed"},
		Rows: []report.Row{{Cells: []report.Cell{
			{Text: "ds1"},
			{Text: "2 GiB", Num: f(2 << 30), Unit: report.UnitBytes},
			{Text: "25%", Num: f(25), Unit: report.UnitPercent},
			{Text: "2026-01-01", Num: f(jan1), Unit: report.UnitDate},
			{Text: "4096 MB", Num: f(4096), Unit: report.UnitMB},
			{Text: "3", Num: f(3), Unit: report.UnitCount},
		}}, {Cells: []report.Cell{
			{Text: "ds2"},
			{Text: "1 TiB", Num: f(1 << 40), Unit: report.UnitBytes},
			{Text: "—"}, // text in a numeric column stays text
			{Text: "—"},
			{Text: "Unlimited"},
			{Text: "4 GiB", Num: f(4 << 30), Unit: report.UnitBytes}, // units disagree: whole column is text
		}}},
	}
	var buf bytes.Buffer
	if err := worksheet(&buf, v); err != nil {
		t.Fatal(err)
	}
	sheet := buf.String()
	for _, want := range []string{
		`<t xml:space="preserve">Capacity (GiB)</t>`,
		`<t xml:space="preserve">Limit (GiB)</t>`,
		`<t xml:space="preserve">Mixed</t>`, // no suffix on a text column
		`<c r="B2" s="3"><v>2</v></c>`,
		`<c r="B3" s="3"><v>1024</v></c>`,
		`<c r="C2" s="4"><v>0.25</v></c>`,
		`<c r="D2" s="5"><v>46023</v></c>`, // Excel serial for 2026-01-01
		`<c r="E2" s="3"><v>4</v></c>`,
		`<c r="E3" t="inlineStr"><is><t xml:space="preserve">Unlimited</t></is></c>`,
		`<c r="F2" t="inlineStr"><is><t xml:space="preserve">3</t></is></c>`,
	} {
		if !strings.Contains(sheet, want) {
			t.Errorf("sheet missing %s", want)
		}
	}
}

func TestXLSXNeverWritesNonFiniteNumbers(t *testing.T) {
	v := report.View{Columns: []string{"Ratio"}, Rows: []report.Row{{Cells: []report.Cell{
		{Text: "∞", Num: f(math.Inf(1)), Unit: report.UnitRatio},
	}}}}
	var buf bytes.Buffer
	if err := worksheet(&buf, v); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "<v>") {
		t.Errorf("non-finite value written as a number: %s", buf.String())
	}
}

// A real negative number stays a number; text that only looks numeric
// next to other characters is still neutralized.
func TestCSVKeepsNegativeNumbers(t *testing.T) {
	n := -5.0
	v := report.View{Columns: []string{"A", "B"}, Rows: []report.Row{
		{Cells: []report.Cell{{Text: "-5", Num: &n}, {Text: "-5+cmd|' /C calc'!A0", Num: &n}}},
	}}
	var buf bytes.Buffer
	if err := CSV(&buf, v); err != nil {
		t.Fatal(err)
	}
	recs, _ := csv.NewReader(&buf).ReadAll()
	if recs[1][0] != "-5" || recs[1][1] != "'-5+cmd|' /C calc'!A0" {
		t.Errorf("got %q", recs[1])
	}
}

// Excel rejects cells over 32,767 characters and sheets over its row
// limit as corrupt, so long text is clipped and extra rows are replaced by
// a note pointing to CSV.
func TestXLSXFitsExcelLimits(t *testing.T) {
	defer func(n int) { maxSheetRows = n }(maxSheetRows)
	maxSheetRows = 4 // header + 3 rows
	long := strings.Repeat("é", maxCellChars+10)
	v := report.View{ID: "files", Label: "Files", Columns: []string{"Path"}}
	for range 5 {
		v.Rows = append(v.Rows, report.Row{Cells: []report.Cell{{Text: long}}})
	}
	got := sheetXML(t, v)
	if strings.Count(got, `<row `) != 4 {
		t.Errorf("rows written = %d, want 4", strings.Count(got, `<row `))
	}
	if !strings.Contains(got, "3 more rows") || !strings.Contains(got, "CSV") {
		t.Error("no note about the rows left out")
	}
	for _, cell := range strings.Split(got, "<t xml:space=\"preserve\">")[1:] {
		text, _, _ := strings.Cut(cell, "</t>")
		if n := len([]rune(text)); n > maxCellChars {
			t.Fatalf("cell of %d characters", n)
		}
	}
	if !strings.Contains(got, `<autoFilter ref="A1:A4"/>`) {
		t.Error("autoFilter does not match the rows written")
	}
}

// A partial view's sheet ends with a row saying what is missing, within
// the row limit too.
func TestXLSXSaysWhenAViewIsPartial(t *testing.T) {
	v := report.View{ID: "files", Label: "Files", Columns: []string{"Path", "Size"}, Partial: "Incomplete: the files on 2 datastores could not be listed."}
	for range 3 {
		v.Rows = append(v.Rows, report.Row{Cells: []report.Cell{{Text: "a.vmdk"}, {Text: "1"}}})
	}
	got := sheetXML(t, v)
	if strings.Count(got, `<row `) != 5 || !strings.Contains(got, "Incomplete: the files on 2 datastores") {
		t.Errorf("partial sheet: %d rows: %s", strings.Count(got, `<row `), got)
	}
	if len(v.Rows) != 3 {
		t.Error("fitSheet changed the report's rows")
	}

	defer func(n int) { maxSheetRows = n }(maxSheetRows)
	maxSheetRows = 4 // header + 3 rows
	got = sheetXML(t, v)
	if strings.Count(got, `<row `) != 4 || !strings.Contains(got, "2 more rows") || !strings.Contains(got, "Incomplete:") {
		t.Errorf("partial sheet at the limit: %d rows: %s", strings.Count(got, `<row `), got)
	}
}

func sheetXML(t *testing.T, v report.View) string {
	t.Helper()
	var buf bytes.Buffer
	if err := worksheet(&buf, fitSheet(v)); err != nil {
		t.Fatal(err)
	}
	if err := xml.Unmarshal(buf.Bytes(), new(struct{})); err != nil {
		t.Fatalf("not well-formed: %v", err)
	}
	return buf.String()
}

// limitWriter fails every write once n bytes have been written, like a
// client that went away mid-download.
type limitWriter struct{ n int }

var errFull = errors.New("writer full")

func (w *limitWriter) Write(p []byte) (int, error) {
	if len(p) > w.n {
		k := w.n
		w.n = 0
		return k, errFull
	}
	w.n -= len(p)
	return len(p), nil
}

// A failed write anywhere in the workbook must be reported, not produce a
// silently truncated file.
func TestXLSXReportsWriteErrors(t *testing.T) {
	now := time.Date(2026, 10, 30, 0, 0, 0, 0, time.UTC)
	r := report.Build(demo.Inventory(now), now)
	// A sheet big enough that the compressor writes out while the sheet
	// is still being written, not only when it is closed.
	big := report.View{ID: "big", Label: "Big", Columns: []string{"N"}}
	for i := range 20000 {
		big.Rows = append(big.Rows, report.NewRow(nil, report.Text(strconv.Itoa(i*7919))))
	}
	r.AddView(big)
	var full bytes.Buffer
	if err := XLSX(&full, r); err != nil {
		t.Fatal(err)
	}
	for limit := 0; limit < full.Len(); limit += 32 << 10 {
		if err := XLSX(&limitWriter{n: limit}, r); !errors.Is(err, errFull) {
			t.Fatalf("limit %d: err = %v, want %v", limit, err, errFull)
		}
	}
}

// Excel reads a CSV without a BOM in the local code page, so "—" and
// accented names turn into mojibake. The BOM marks the file as UTF-8.
func TestCSVStartsWithUTF8BOM(t *testing.T) {
	var buf bytes.Buffer
	if err := CSV(&buf, report.View{Columns: []string{"Name"}, Rows: []report.Row{{Cells: []report.Cell{{Text: "—"}}}}}); err != nil {
		t.Fatal(err)
	}
	if got := buf.String(); got != "\uFEFFName\n—\n" {
		t.Errorf("CSV = %q", got)
	}
}

// Percent cells keep one decimal: a whole-percent format would show a
// datastore with 9.6% free as 10%, contradicting the under-10% finding.
func TestXLSXPercentKeepsOneDecimal(t *testing.T) {
	want := `<xf numFmtId="166"`
	xfStart := strings.Index(styles, "<cellXfs")
	if xfStart < 0 {
		t.Fatal("styles have no cellXfs")
	}
	if !strings.Contains(styles, `<numFmt numFmtId="166" formatCode="0.0%"/>`) || strings.Count(styles[:xfStart], "<numFmt ") != 3 {
		t.Fatalf("styles do not define the 0.0%% number format")
	}
	xfs := strings.Split(styles[xfStart:], "<xf ")
	if got := "<xf " + xfs[stylePercent+1]; !strings.HasPrefix(got, want) {
		t.Errorf("percent style is %q, want 0.0%% (%s)", got, want)
	}
}

// A view's lead column (report.Lead) is the sheet's first column, with
// its unit, and the notes at the end stay in column A.
func TestXLSXWritesTheLeadColumn(t *testing.T) {
	gib := float64(1 << 30)
	v := report.View{ID: "vms", Label: "VMs", Columns: []string{"Name"}, Partial: "Incomplete: some datastores.",
		Lead: &report.Lead{Column: "vCenter", Values: []report.Cell{{Text: "vc1"}, {Text: "2", Num: &gib, Unit: report.UnitBytes}}, Starts: []int{0, 2}}}
	for _, n := range []string{"a", "b", "c", "d"} {
		v.Rows = append(v.Rows, report.Row{Cells: []report.Cell{{Text: n}}})
	}
	got := sheetXML(t, v)
	for _, want := range []string{
		`<c r="A1" t="inlineStr" s="1"><is><t xml:space="preserve">vCenter (GiB)</t>`,
		`<c r="B1" t="inlineStr" s="1"><is><t xml:space="preserve">Name</t>`,
		`<c r="A2" t="inlineStr"><is><t xml:space="preserve">vc1</t>`, `<c r="B2" t="inlineStr"><is><t xml:space="preserve">a</t>`,
		`<c r="A3" t="inlineStr"><is><t xml:space="preserve">vc1</t>`, `<c r="B5" t="inlineStr"><is><t xml:space="preserve">d</t>`,
		`<c r="A6" t="inlineStr"><is><t xml:space="preserve">Incomplete: some datastores.</t>`,
		`<autoFilter ref="A1:B6"/>`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %s in %s", want, got)
		}
	}
	if !strings.Contains(got, `<c r="A4" s=`) {
		t.Errorf("the lead's number is not a number: %s", got)
	}

	defer func(n int) { maxSheetRows = n }(maxSheetRows)
	maxSheetRows = 4 // header + 3 rows: 1 row and the two notes
	got = sheetXML(t, v)
	if !strings.Contains(got, `<c r="A3" t="inlineStr"><is><t xml:space="preserve">3 more rows`) || !strings.Contains(got, `<c r="A4" t="inlineStr"><is><t xml:space="preserve">Incomplete:`) {
		t.Errorf("notes at the row limit: %s", got)
	}
}

// A view without columns (an extension's) still gets its notes.
func TestXLSXNotesOnAViewWithoutColumns(t *testing.T) {
	got := sheetXML(t, report.View{ID: "x", Label: "X", Partial: "Incomplete."})
	if !strings.Contains(got, "Incomplete.") {
		t.Errorf("no note: %s", got)
	}
}

// A date is written as the day it is in its own zone, the day the app
// shows, not the UTC day: 20:00 in New York on 14 December is already the
// 15th in UTC.
func TestXLSXDateIsTheDayInItsOwnZone(t *testing.T) {
	ny := time.FixedZone("EST", -5*3600)
	at := time.Date(2026, 12, 14, 20, 0, 0, 0, ny)
	_, off := at.Zone()
	v := report.View{Columns: []string{"Scan"}, Rows: []report.Row{{Cells: []report.Cell{
		{Text: report.FormatTime(at), Num: f(float64(at.Unix())), Unit: report.UnitDate, Offset: int32(off)},
	}}}}
	var buf bytes.Buffer
	if err := worksheet(&buf, v); err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`<c r="A2" s="5"><v>([0-9.]+)</v>`).FindStringSubmatch(buf.String())
	if m == nil {
		t.Fatalf("no date cell in %s", buf.String())
	}
	serial, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		t.Fatal(err)
	}
	// Excel day 0 is 1899-12-30; 46370 is 2026-12-14.
	if day := math.Floor(serial); day != 46370 {
		t.Errorf("Excel serial %v is day %v, want 46370 (2026-12-14)", serial, day)
	}
}
