// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build race

package report_test

// raceEnabled shrinks heavy tests: the race detector multiplies memory use.
const raceEnabled = true
