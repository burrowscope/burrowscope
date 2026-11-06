// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build !windows

package app

import "syscall"

// exclusiveBind is a no-op off Windows: Unix kernels only let another
// socket share a bound port when both opt in with SO_REUSEPORT and, on
// Linux, run as the same user.
func exclusiveBind(_, _ string, _ syscall.RawConn) error { return nil }
