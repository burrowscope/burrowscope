// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build !windows

package app

// attachConsole: outside Windows, BurrowScope always runs from a terminal.
func attachConsole() bool { return true }

func showMessage(string, string) {}
