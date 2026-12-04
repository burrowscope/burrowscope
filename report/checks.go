// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package report

import (
	"cmp"
	"slices"
	"strings"
)

// Check is one health check, described for documentation: what it looks
// for, how serious a finding is, and the view that lists what it found.
type Check struct {
	Rule     string // stable id, as in a finding's Rule
	Severity Tone   // ToneCrit, ToneWarn or ToneMuted (info)
	Title    string // e.g. "Snapshots older than 30 days"
	View     string // the view a finding opens
}

// Checks lists every health check, critical first, then by title. The
// website's docs are generated from it, so they can't drift from the app.
func Checks() []Check {
	out := make([]Check, 0, len(rules))
	for id, r := range rules {
		// A rule's title counts its findings ("2 snapshots older than…");
		// without the count it names the check.
		_, title, _ := strings.Cut(r.title(2), " ")
		out = append(out, Check{Rule: id, Severity: r.severity, Title: strings.ToUpper(title[:1]) + title[1:], View: r.view})
	}
	order := map[Tone]int{ToneCrit: 0, ToneWarn: 1, ToneMuted: 2}
	slices.SortFunc(out, func(a, b Check) int {
		return cmp.Or(cmp.Compare(order[a.Severity], order[b.Severity]), cmp.Compare(a.Title, b.Title))
	})
	return out
}
