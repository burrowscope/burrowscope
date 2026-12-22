// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package notices holds the third-party notices shipped in the program:
// the license of every module compiled into it, and of Go. The app serves
// them at /third-party-notices.txt and prints them with -notices. An
// edition that links more modules (Pro) sets Text to its own notices
// before the app starts.
package notices

import _ "embed"

// Text is the program's third-party notices (THIRD_PARTY_NOTICES.txt,
// written by tools/mknotices: `make notices`).
//
//go:embed THIRD_PARTY_NOTICES.txt
var Text string
