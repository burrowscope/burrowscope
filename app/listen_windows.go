// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

package app

import "syscall"

// soExclusiveAddrUse is SO_EXCLUSIVEADDRUSE (~SO_REUSEADDR). Without it,
// another local user can bind the same loopback port with SO_REUSEADDR
// and intercept connections, e.g. to serve a fake login page.
const soExclusiveAddrUse = ^syscall.SO_REUSEADDR

func exclusiveBind(_, _ string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, soExclusiveAddrUse, 1)
	})
	if err != nil {
		return err
	}
	return serr
}
