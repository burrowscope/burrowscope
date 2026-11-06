// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package logbuf keeps the most recent log records in memory so the app can
// show a live log. It wraps the terminal's slog handler: every record, down
// to Debug, goes into the buffer, and the terminal still gets only what its
// own level allows.
package logbuf

import (
	"context"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Limits keep memory bounded however chatty or hostile the logged data is
// (log lines can carry names from vCenter or an imported scan).
const (
	maxEntries = 5000
	maxText    = 2000 // per message and per attribute string
)

// Entry is one log record, flattened for the UI.
type Entry struct {
	Seq   uint64    `json:"seq"`
	Time  time.Time `json:"time"`
	Level string    `json:"level"`
	Msg   string    `json:"msg"`
	Attrs string    `json:"attrs"`
}

// Buffer is a ring of recent entries.
type Buffer struct {
	mu   sync.Mutex
	ring []Entry // up to maxEntries; once full, head is the oldest
	head int
	next uint64 // seq of the next entry; seqs start at 1
}

// New returns an empty buffer.
func New() *Buffer { return &Buffer{next: 1} }

// Since returns up to limit entries with Seq > after, oldest first, and the
// Seq to pass back as after next time: the last entry returned, so a
// truncated page is continued rather than skipped.
func (b *Buffer) Since(after uint64, limit int) ([]Entry, uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []Entry{}
	for i := range b.ring {
		e := b.ring[(b.head+i)%len(b.ring)]
		if e.Seq > after {
			out = append(out, e)
			if len(out) == limit {
				break
			}
		}
	}
	if len(out) == 0 {
		return out, max(after, b.next-1)
	}
	return out, out[len(out)-1].Seq
}

func (b *Buffer) add(e Entry) {
	b.mu.Lock()
	defer b.mu.Unlock()
	e.Seq = b.next
	b.next++
	if len(b.ring) < maxEntries {
		b.ring = append(b.ring, e)
		return
	}
	b.ring[b.head] = e // overwrite the oldest
	b.head = (b.head + 1) % maxEntries
}

// Handler returns a slog handler that records into b and forwards to next.
func (b *Buffer) Handler(next slog.Handler) slog.Handler {
	return &handler{buf: b, next: next}
}

type handler struct {
	buf    *Buffer
	next   slog.Handler
	prefix string // rendered WithAttrs attributes
	group  string // WithGroup prefix for attribute keys
}

// Enabled is true for every level: the buffer keeps Debug even when the
// terminal shows only Info.
func (h *handler) Enabled(context.Context, slog.Level) bool { return true }

func (h *handler) Handle(ctx context.Context, r slog.Record) error {
	var sb strings.Builder
	sb.WriteString(h.prefix)
	r.Attrs(func(a slog.Attr) bool {
		writeAttr(&sb, h.group, a)
		return true
	})
	h.buf.add(Entry{Time: r.Time, Level: r.Level.String(), Msg: clip(r.Message), Attrs: clip(strings.TrimSpace(sb.String()))})
	if h.next.Enabled(ctx, r.Level) {
		return h.next.Handle(ctx, r)
	}
	return nil
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	var sb strings.Builder
	sb.WriteString(h.prefix)
	for _, a := range attrs {
		writeAttr(&sb, h.group, a)
	}
	return &handler{buf: h.buf, next: h.next.WithAttrs(attrs), prefix: sb.String(), group: h.group}
}

func (h *handler) WithGroup(name string) slog.Handler {
	return &handler{buf: h.buf, next: h.next.WithGroup(name), prefix: h.prefix, group: h.group + name + "."}
}

func writeAttr(sb *strings.Builder, group string, a slog.Attr) {
	a.Value = a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return
	}
	if a.Value.Kind() == slog.KindGroup {
		for _, ga := range a.Value.Group() {
			writeAttr(sb, group+a.Key+".", ga)
		}
		return
	}
	v := clip(a.Value.String())
	if v == "" || strings.ContainsAny(v, " \"=\t\n") {
		v = strconv.Quote(v)
	}
	sb.WriteString(" " + group + a.Key + "=" + v)
}

func clip(s string) string {
	if len(s) <= maxText {
		return s
	}
	return strings.ToValidUTF8(s[:maxText], "") + "…"
}
