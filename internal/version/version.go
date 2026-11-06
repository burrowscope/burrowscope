// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package version holds build metadata, set at link time:
//
//	go build -ldflags "-X github.com/burrowscope/burrowscope/internal/version.Version=v1.2.3"
package version

// Version is the release version, or "dev" for local builds.
var Version = "dev"

// Commit is the git commit the binary was built from.
var Commit = "unknown"
