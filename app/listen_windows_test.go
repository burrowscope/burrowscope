// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

package app

import (
	"context"
	"io"
	"log/slog"
	"net"
	"syscall"
	"testing"
)

// The attack exclusiveBind prevents: a second socket that sets
// SO_REUSEADDR binding the same loopback port and stealing connections.
func TestExclusiveBindBlocksPortSharing(t *testing.T) {
	ctx := context.Background()
	ln, err := listen(ctx, "127.0.0.1:0", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	thief := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		}); err != nil {
			return err
		}
		return serr
	}}
	if ln2, err := thief.Listen(ctx, "tcp", ln.Addr().String()); err == nil {
		ln2.Close()
		t.Fatal("a second SO_REUSEADDR socket bound the same port")
	}
}
