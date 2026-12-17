// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

const committed = "../../assets/icon"

func readPNG(t *testing.T, path string) image.Image {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return img
}

// The committed icons must be what the code draws, so `make icons` is a
// no-op until the art changes. Pixels, not bytes: PNG compression may
// differ between Go versions. Only the small sizes, to keep the race
// build quick (the full set takes about a minute there).
func TestRenderMatchesCommittedIcons(t *testing.T) {
	for _, n := range []int{16, 24, 32, 48, 64} {
		want := readPNG(t, filepath.Join(committed, fmt.Sprintf("burrowscope-%d.png", n)))
		got := render(n)
		if got.Bounds() != want.Bounds() {
			t.Fatalf("%d: bounds %v, want %v", n, got.Bounds(), want.Bounds())
		}
		for y := range n {
			for x := range n {
				if g, w := got.At(x, y), want.At(x, y); g != w {
					t.Fatalf("%d: pixel (%d,%d) is %v, committed %v", n, x, y, g, w)
				}
			}
		}
	}
}

func TestRenderShape(t *testing.T) {
	img := render(64)
	alpha := func(x, y int) uint8 { return img.NRGBAAt(x, y).A }
	if a := alpha(0, 0); a != 0 {
		t.Errorf("corner is not transparent: alpha %d", a)
	}
	if a := alpha(32, 4); a != 255 {
		t.Errorf("top edge inside the square is not opaque: alpha %d", a)
	}
	// The gopher's head is white in the middle of the icon.
	if c := img.NRGBAAt(32, 24); c.R != 0xFF || c.G != 0xFF || c.B != 0xFF {
		t.Errorf("head is %v, want white", c)
	}
}

// The ICO and ICNS of the committed PNGs must be the committed files.
func TestPackersMatchCommittedFiles(t *testing.T) {
	pngs := map[int][]byte{}
	for _, n := range pngSizes {
		b, err := os.ReadFile(filepath.Join(committed, fmt.Sprintf("burrowscope-%d.png", n)))
		if err != nil {
			t.Fatal(err)
		}
		pngs[n] = b
	}
	for name, got := range map[string][]byte{"burrowscope.ico": ico(pngs), "burrowscope.icns": icns(pngs)} {
		want, err := os.ReadFile(filepath.Join(committed, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs from the committed file (%d bytes, want %d)", name, len(got), len(want))
		}
	}
}

func TestIcoLayout(t *testing.T) {
	pngs := map[int][]byte{}
	for _, n := range icoSizes {
		pngs[n] = bytes.Repeat([]byte{byte(n)}, n) // stand-in data of a known length
	}
	b := ico(pngs)
	le := binary.LittleEndian
	if le.Uint16(b[0:]) != 0 || le.Uint16(b[2:]) != 1 || int(le.Uint16(b[4:])) != len(icoSizes) {
		t.Fatalf("header % x", b[:6])
	}
	for i, n := range icoSizes {
		e := b[6+16*i:]
		dim := int(e[0])
		if dim == 0 {
			dim = 256
		}
		size, off := int(le.Uint32(e[8:])), int(le.Uint32(e[12:]))
		if dim != n || int(e[1]) != int(e[0]) || le.Uint16(e[6:]) != 32 || size != n {
			t.Errorf("entry %d: dim %d, bpp %d, size %d; want %d", i, dim, le.Uint16(e[6:]), size, n)
		}
		if !bytes.Equal(b[off:off+size], pngs[n]) {
			t.Errorf("entry %d: offset %d does not point at its image", i, off)
		}
	}
}

func TestIcnsLayout(t *testing.T) {
	pngs := map[int][]byte{}
	for _, n := range pngSizes {
		pngs[n] = bytes.Repeat([]byte{1}, n)
	}
	b := icns(pngs)
	if string(b[:4]) != "icns" || int(binary.BigEndian.Uint32(b[4:])) != len(b) {
		t.Fatalf("header % x, file %d bytes", b[:8], len(b))
	}
	var types []string
	for p := 8; p < len(b); {
		n := int(binary.BigEndian.Uint32(b[p+4:]))
		if n < 8 || p+n > len(b) {
			t.Fatalf("entry at %d has length %d", p, n)
		}
		types = append(types, string(b[p:p+4]))
		p += n
	}
	// Only the types Apple's iconutil writes for an app icon: PNG in the
	// small legacy slots (icp4, icp5, icp6) is drawn as noise by macOS in
	// places such as Finder's "replace?" alert.
	want := []string{"ic07", "ic08", "ic09", "ic10", "ic11", "ic12", "ic13", "ic14"}
	if !slices.Equal(types, want) {
		t.Errorf("entries %v, want %v", types, want)
	}
}

func TestPolygonContains(t *testing.T) {
	sq := newPath(0, 0).line(10, 0).line(10, 10).line(0, 10)
	for _, c := range []struct {
		x, y float64
		in   bool
	}{{5, 5, true}, {-1, 5, false}, {5, 11, false}, {9.9, 0.1, true}} {
		if got := sq.contains(c.x, c.y); got != c.in {
			t.Errorf("contains(%v, %v) = %v", c.x, c.y, got)
		}
	}
	// arc goes the increasing-angle way round: from (1,0) to (0,1) through
	// the first quadrant, ending exactly on the target.
	p := newPath(1, 0).arc(0, 0, 1, 0, 1)
	if x, y := p.last(); x != 0 || y != 1 {
		t.Errorf("arc ends at (%v, %v)", x, y)
	}
	for i := range p.xs {
		if p.xs[i] < -1e-9 || p.ys[i] < -1e-9 {
			t.Errorf("arc point (%v, %v) leaves the first quadrant", p.xs[i], p.ys[i])
		}
	}
}

func TestRun(t *testing.T) {
	// The small sizes only: the full set takes about a minute under -race.
	saved := pngSizes
	pngSizes = []int{16, 32}
	t.Cleanup(func() { pngSizes = saved })

	out := filepath.Join(t.TempDir(), "a", "icon") // run creates missing folders
	if err := run(out); err != nil {
		t.Fatal(err)
	}
	for _, n := range pngSizes {
		if b := readPNG(t, filepath.Join(out, fmt.Sprintf("burrowscope-%d.png", n))).Bounds(); b.Dx() != n || b.Dy() != n {
			t.Errorf("burrowscope-%d.png is %v", n, b)
		}
	}
	for _, name := range []string{"burrowscope.ico", "burrowscope.icns"} {
		if fi, err := os.Stat(filepath.Join(out, name)); err != nil || fi.Size() == 0 {
			t.Errorf("%s: %v", name, err)
		}
	}

	// A file where the folder should be.
	blocked := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(filepath.Join(blocked, "icon")); err == nil {
		t.Error("run wrote into a path under a file")
	}
}
