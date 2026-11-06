// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

package report

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	kib = 1 << 10
	mib = 1 << 20
	gib = 1 << 30
	tib = 1 << 40
)

const dash = "—"

func txt(s string) Cell {
	if s == "" {
		s = dash
	}
	return Cell{Text: s}
}

func toned(s string, t Tone) Cell {
	c := txt(s)
	c.Tone = t
	return c
}

// num is a cell whose number is only a sort key.
func num(s string, v float64) Cell { return measure(s, v, UnitNone) }

// measure is a cell showing s whose underlying value is v in unit u.
func measure(s string, v float64, u Unit) Cell {
	c := txt(s)
	c.Num, c.Unit = &v, u
	return c
}

func intCell(v int64) Cell { return measure(strconv.FormatInt(v, 10), float64(v), UnitCount) }

func bytesCell(b int64) Cell { return measure(fmtBytes(b), float64(b), UnitBytes) }

func mbCell(mb int64) Cell { return measure(fmtMB(mb), float64(mb), UnitMB) }

func mhzCell(mhz int64) Cell { return measure(fmtMHz(mhz), float64(mhz), UnitMHz) }

func daysCell(d int) Cell { return measure(fmtDays(d), float64(d), UnitDays) }

func ratioCell(a, b float64) Cell {
	if b <= 0 {
		return txt("")
	}
	return measure(ratio(a, b), a/b, UnitRatio)
}

func pctCell(p float64, t Tone) Cell {
	c := measure(fmt.Sprintf("%.0f%%", p), p, UnitPercent)
	c.Tone = t
	return c
}

func dateCell(t time.Time) Cell {
	if t.IsZero() {
		return txt("")
	}
	return measure(t.Format("2006-01-02"), float64(t.Unix()), UnitDate)
}

func fmtBytes(b int64) string {
	switch {
	case b <= 0:
		return "0 B"
	case b >= tib:
		return trimFloat(float64(b)/tib) + " TiB"
	case b >= gib:
		return trimFloat(float64(b)/gib) + " GiB"
	case b >= mib:
		return trimFloat(float64(b)/mib) + " MiB"
	case b >= kib:
		return trimFloat(float64(b)/kib) + " KiB"
	}
	return strconv.FormatInt(b, 10) + " B"
}

// trimFloat prints one decimal below 10 and none above, like "4.2" or "120".
func trimFloat(f float64) string {
	if f < 10 {
		return strings.TrimSuffix(strconv.FormatFloat(f, 'f', 1, 64), ".0")
	}
	return strconv.FormatFloat(f, 'f', 0, 64)
}

func fmtMB(mb int64) string { return fmtBytes(mb * mib) }

func fmtMHz(mhz int64) string {
	if mhz >= 10000 {
		return trimFloat(float64(mhz)/1000) + " GHz"
	}
	return strconv.FormatInt(mhz, 10) + " MHz"
}

func fmtLimitMHz(mhz int64) string {
	if mhz < 0 {
		return "Unlimited"
	}
	return fmtMHz(mhz)
}

func fmtLimitMB(mb int64) string {
	if mb < 0 {
		return "Unlimited"
	}
	return fmtMB(mb)
}

func fmtDate(t time.Time) string {
	if t.IsZero() {
		return dash
	}
	return t.Format("2006-01-02")
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return dash
	}
	return t.Format("2006-01-02 15:04 MST")
}

func days(now, t time.Time) int {
	if t.IsZero() || t.After(now) {
		return 0
	}
	return int(now.Sub(t).Hours() / 24)
}

func fmtDays(d int) string {
	if d == 1 {
		return "1 day"
	}
	return strconv.Itoa(d) + " days"
}

func yesNo(b bool) string {
	if b {
		return "Yes"
	}
	return "No"
}

func onOff(b bool) string {
	if b {
		return "Enabled"
	}
	return "Disabled"
}

func pct(part, whole float64) float64 {
	if whole <= 0 {
		return 0
	}
	return part / whole * 100
}

func ratio(a, b float64) string {
	if b <= 0 {
		return dash
	}
	return strconv.FormatFloat(a/b, 'f', 1, 64) + " : 1"
}

func joinOr(xs []string) string {
	if len(xs) == 0 {
		return dash
	}
	return strings.Join(xs, ", ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

var powerLabels = map[string]string{"poweredOn": "On", "poweredOff": "Off", "suspended": "Suspended"}

func powerCell(state string, template bool) Cell {
	if template {
		return toned("Template", ToneMuted)
	}
	label, ok := powerLabels[state]
	if !ok {
		label = state
	}
	if state == "poweredOn" {
		return toned(label, ToneOK)
	}
	return toned(label, ToneMuted)
}
