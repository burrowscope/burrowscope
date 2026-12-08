// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package logbuf

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestBufferKeepsDebugButTerminalKeepsItsLevel(t *testing.T) {
	var term bytes.Buffer
	b := New()
	log := slog.New(b.Handler(slog.NewTextHandler(&term, &slog.HandlerOptions{Level: slog.LevelInfo})))

	log.Debug("collected", "section", "hosts", "took", "2.8s")
	log.With("server", "vcsa01").WithGroup("req").Info("scan", "user", "audit user")

	got, last := b.Since(0, 100)
	if len(got) != 2 || last != 2 {
		t.Fatalf("entries %d, last %d", len(got), last)
	}
	if got[0].Level != "DEBUG" || got[0].Attrs != "section=hosts took=2.8s" {
		t.Errorf("debug entry = %+v", got[0])
	}
	if got[1].Attrs != `server=vcsa01 req.user="audit user"` {
		t.Errorf("attrs = %q", got[1].Attrs)
	}
	if strings.Contains(term.String(), "collected") || !strings.Contains(term.String(), "scan") {
		t.Errorf("terminal output = %q", term.String())
	}
	if more, _ := b.Since(last, 100); len(more) != 0 {
		t.Errorf("Since(last) = %d entries", len(more))
	}
}

func TestBufferIsBounded(t *testing.T) {
	b := New()
	log := slog.New(b.Handler(slog.DiscardHandler))
	for range maxEntries + 10 {
		log.Info(strings.Repeat("x", maxText+50))
	}
	got, last := b.Since(0, maxEntries*2)
	if len(got) != maxEntries || got[0].Seq != 11 || last != maxEntries+10 {
		t.Fatalf("len %d, first %d, last %d", len(got), got[0].Seq, last)
	}
	if len(got[0].Msg) > maxText+len("…") {
		t.Errorf("message not clipped: %d", len(got[0].Msg))
	}
	if page, _ := b.Since(0, 50); len(page) != 50 {
		t.Errorf("limit not applied: %d", len(page))
	}
}

// Paging through a full buffer must reach every entry, in order: a
// truncated page's cursor is its last entry, not the newest stored.
func TestSincePagesWithoutGaps(t *testing.T) {
	b := New()
	log := slog.New(b.Handler(slog.DiscardHandler))
	for range maxEntries + 123 {
		log.Info("x")
	}
	var seen []uint64
	after := uint64(0)
	for range 20 {
		page, last := b.Since(after, 1000)
		if len(page) == 0 {
			break
		}
		for _, e := range page {
			seen = append(seen, e.Seq)
		}
		after = last
	}
	if len(seen) != maxEntries || seen[0] != 124 || seen[len(seen)-1] != maxEntries+123 {
		t.Fatalf("paged %d entries, first %d, last %d", len(seen), seen[0], seen[len(seen)-1])
	}
	for i := 1; i < len(seen); i++ {
		if seen[i] != seen[i-1]+1 {
			t.Fatalf("gap or reorder at %d: %d after %d", i, seen[i], seen[i-1])
		}
	}
}

// Group attributes flatten to dotted keys and empty attributes are
// dropped, as slog's own text handler does.
func TestGroupAndEmptyAttrs(t *testing.T) {
	b := New()
	log := slog.New(b.Handler(slog.DiscardHandler))
	log.Info("m", slog.Group("req", "id", 7, slog.Group("peer", "ip", "127.0.0.1")), slog.Attr{}, "empty", "")

	got, _ := b.Since(0, 1)
	if want := `req.id=7 req.peer.ip=127.0.0.1 empty=""`; len(got) != 1 || got[0].Attrs != want {
		t.Fatalf("attrs = %+v, want %q", got, want)
	}
}
