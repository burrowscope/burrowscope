// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

// Command burrowscope is a local, browser-based vSphere inventory and
// health tool. Run it and it opens the app in your default browser.
package main

import (
	"os"

	"github.com/burrowscope/burrowscope/app"
	"github.com/burrowscope/burrowscope/edition"
)

func main() { os.Exit(app.Main(edition.Free())) }
