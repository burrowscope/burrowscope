// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

// Command mkicons draws BurrowScope's app icon (the gopher peeking out of
// its burrow on a teal rounded square, as in assets/burrowscope-app-icon.svg)
// and writes the files the builds use: PNGs for Linux, an .ico for the
// Windows resource and an .icns for the macOS app bundle. Standard library
// only. Run it with `make icons`.
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"log"
	"math"
	"os"
	"path/filepath"
)

type rgb [3]float64

// Colours from assets/burrowscope-app-icon.svg.
var (
	tealHi = rgb{0x14, 0x95, 0x8A}
	tealLo = rgb{0x0B, 0x5F, 0x58}
	mound  = rgb{0x0A, 0x56, 0x50}
	hole   = rgb{0x06, 0x2E, 0x2F}
	ink    = rgb{0x10, 0x28, 0x2E}
	white  = rgb{0xFF, 0xFF, 0xFF}
	earIn  = rgb{0xA9, 0xDC, 0xD3}
)

// pngSizes are written as burrowscope-<n>.png and used by the ICO and ICNS.
var pngSizes = []int{16, 24, 32, 48, 64, 128, 256, 512, 1024}

// icoSizes go into the Windows .ico (256 is the largest it holds).
var icoSizes = [...]int{16, 24, 32, 48, 64, 128, 256}

func main() {
	out := flag.String("out", "assets/icon", "output directory")
	flag.Parse()
	if err := run(*out); err != nil {
		log.Fatal(err)
	}
}

// run writes every icon file into out; it is main's body, for tests.
func run(out string) error {
	if err := os.MkdirAll(out, 0o750); err != nil {
		return err
	}
	pngs := map[int][]byte{}
	for _, n := range pngSizes {
		var buf bytes.Buffer
		if err := png.Encode(&buf, render(n)); err != nil {
			return err
		}
		pngs[n] = buf.Bytes()
		if err := os.WriteFile(filepath.Join(out, fmt.Sprintf("burrowscope-%d.png", n)), pngs[n], 0o600); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(out, "burrowscope.ico"), ico(pngs), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, "burrowscope.icns"), icns(pngs), 0o600)
}

// render draws the icon at n×n pixels, 4×4 supersampled for smooth edges.
func render(n int) *image.NRGBA {
	const ss = 4
	size := float64(n)
	inset := size * 0.06 // room for the shape, as app icons on macOS expect
	side := size - 2*inset
	radius := side * 7 / 32
	unit := side / 32 // the SVG art is drawn on a 32-unit grid

	img := image.NewNRGBA(image.Rect(0, 0, n, n))
	for y := range n {
		for x := range n {
			var bg float64
			var sum rgb
			for sy := range ss {
				for sx := range ss {
					px := float64(x) + (float64(sx)+0.5)/ss
					py := float64(y) + (float64(sy)+0.5)/ss
					if roundedRect(px, py, inset, side, radius) > 0 {
						continue
					}
					bg++
					c := colorAt((px-inset)/unit, (py-inset)/unit)
					for i := range sum {
						sum[i] += c[i]
					}
				}
			}
			if bg == 0 {
				continue
			}
			var c [3]uint8
			for i := range c {
				c[i] = uint8(math.Round(sum[i] / bg))
			}
			img.SetNRGBA(x, y, color.NRGBA{c[0], c[1], c[2], uint8(math.Round(255 * bg / (ss * ss)))})
		}
	}
	return img
}

// lift raises the art to centre it in the square, as the SVG's
// translate(0 -2.2) does.
const lift = 2.2

// colorAt is the colour at (gx, gy) on the 32-unit grid, inside the square.
func colorAt(gx, gy float64) rgb {
	ax, ay := gx, gy+lift
	for _, l := range layers {
		if l.clipped && !(ay < 22.5 || inEllipse(ax, ay, 16, 22.5, 11, 3)) {
			continue // below the burrow's centre line and outside the opening
		}
		if l.in(ax, ay) {
			return l.c
		}
	}
	t := math.Max(0, math.Min(1, (gx+gy)/64)) // diagonal background gradient
	var c rgb
	for i := range c {
		c[i] = tealHi[i] + (tealLo[i]-tealHi[i])*t
	}
	return c
}

type layer struct {
	c       rgb
	clipped bool // hidden inside the burrow, as the SVG's #emerge clip
	in      func(x, y float64) bool
}

func circle(cx, cy, r float64) func(x, y float64) bool {
	return func(x, y float64) bool { return math.Hypot(x-cx, y-cy) <= r }
}

func inEllipse(x, y, cx, cy, rx, ry float64) bool {
	dx, dy := (x-cx)/rx, (y-cy)/ry
	return dx*dx+dy*dy <= 1
}

// layers is the art from top to bottom; the first one hit gives the colour.
var layers = []layer{
	{ink, false, nose.contains},
	{ink, false, circle(13.4, 16.2, 1.35)},
	{ink, false, circle(18.6, 16.2, 1.35)},
	{white, true, head.contains},
	{earIn, true, circle(10, 11.6, 1.25)},
	{earIn, true, circle(22, 11.6, 1.25)},
	{white, true, circle(10.4, 12, 2.5)},
	{white, true, circle(21.6, 12, 2.5)},
	{hole, false, func(x, y float64) bool { return inEllipse(x, y, 16, 22.5, 11, 3) }},
	{mound, false, func(x, y float64) bool { return inEllipse(x, y, 16, 22.7, 13, 4.2) }},
}

// The head and nose paths from the SVG, flattened to polygons.
var (
	head = newPath(8, 28.2).
		cubic(8, 22.2, 8.4, 18.2, 9.5, 15.4).
		cubic(10.8, 12, 13.2, 10, 16, 10).
		cubic(18.8, 10, 21.2, 12, 22.5, 15.4).
		cubic(23.6, 18.2, 24, 22.2, 24, 28.2)
	nose = newPath(14.4, 18.7).
		line(17.6, 18.7).
		cubic(18.1, 18.7, 18.3, 19.3, 17.9, 19.7).
		line(16.5, 20.8).
		arc(16, 20.31, 0.7, 15.5, 20.8).
		line(14.1, 19.7).
		cubic(13.7, 19.3, 13.9, 18.7, 14.4, 18.7)
)

type polygon struct{ xs, ys []float64 }

func newPath(x, y float64) *polygon { return &polygon{[]float64{x}, []float64{y}} }

func (p *polygon) last() (float64, float64) { return p.xs[len(p.xs)-1], p.ys[len(p.ys)-1] }

func (p *polygon) line(x, y float64) *polygon {
	p.xs, p.ys = append(p.xs, x), append(p.ys, y)
	return p
}

func (p *polygon) cubic(x1, y1, x2, y2, x, y float64) *polygon {
	x0, y0 := p.last()
	const steps = 24
	for i := 1; i <= steps; i++ {
		t := float64(i) / steps
		a, b, c, d := (1-t)*(1-t)*(1-t), 3*(1-t)*(1-t)*t, 3*(1-t)*t*t, t*t*t
		p.line(a*x0+b*x1+c*x2+d*x, a*y0+b*y1+c*y2+d*y)
	}
	return p
}

// arc follows the circle centred on (cx, cy) from the current point to
// (x, y), through increasing angles (the SVG's sweep flag 1).
func (p *polygon) arc(cx, cy, r, x, y float64) *polygon {
	x0, y0 := p.last()
	a0, a1 := math.Atan2(y0-cy, x0-cx), math.Atan2(y-cy, x-cx)
	if a1 < a0 {
		a1 += 2 * math.Pi
	}
	const steps = 12
	for i := 1; i < steps; i++ {
		a := a0 + (a1-a0)*float64(i)/steps
		p.line(cx+r*math.Cos(a), cy+r*math.Sin(a))
	}
	return p.line(x, y)
}

// contains is an even-odd point-in-polygon test; the path closes itself.
func (p *polygon) contains(x, y float64) bool {
	in := false
	for i, j := 0, len(p.xs)-1; i < len(p.xs); j, i = i, i+1 {
		if (p.ys[i] > y) != (p.ys[j] > y) &&
			x < p.xs[j]+(y-p.ys[j])*(p.xs[i]-p.xs[j])/(p.ys[i]-p.ys[j]) {
			in = !in
		}
	}
	return in
}

// roundedRect is the signed distance to a square of the given side at
// (inset, inset) with rounded corners: negative inside.
func roundedRect(x, y, inset, side, r float64) float64 {
	half := side / 2
	cx, cy := inset+half, inset+half
	qx := math.Abs(x-cx) - (half - r)
	qy := math.Abs(y-cy) - (half - r)
	return math.Hypot(math.Max(qx, 0), math.Max(qy, 0)) + math.Min(math.Max(qx, qy), 0) - r
}

// ico packs PNG images into a Windows icon file (PNG entries, Vista+).
func ico(pngs map[int][]byte) []byte {
	var head, body bytes.Buffer
	le := binary.LittleEndian
	_ = binary.Write(&head, le, [3]uint16{0, 1, uint16(len(icoSizes))})
	offset := 6 + 16*len(icoSizes)
	for _, n := range icoSizes {
		var dim uint8 // 0 means 256
		if n > 0 && n < 256 {
			dim = uint8(n)
		}
		data := pngs[n]
		_ = binary.Write(&head, le, struct {
			W, H, Colors, Reserved uint8
			Planes, BPP            uint16
			Size, Offset           uint32
		}{dim, dim, 0, 0, 1, 32, u32(len(data)), u32(offset)})
		body.Write(data)
		offset += len(data)
	}
	return append(head.Bytes(), body.Bytes()...)
}

// icns packs PNG images into a macOS icon file, with the types Apple's
// iconutil writes for an app icon: 128 to 1024 px and the @2x ones (ic11
// is 16 pt at 2x, ic12 32 pt). Not icp4/icp5/icp6: macOS draws PNG in those
// small legacy slots as noise in places (Finder's "replace?" alert); it
// scales the small sizes down from these.
func icns(pngs map[int][]byte) []byte {
	entries := []struct {
		typ  string
		size int
	}{
		{"ic07", 128}, {"ic08", 256}, {"ic09", 512}, {"ic10", 1024},
		{"ic11", 32}, {"ic12", 64}, {"ic13", 256}, {"ic14", 512},
	}
	var body bytes.Buffer
	for _, e := range entries {
		body.WriteString(e.typ)
		_ = binary.Write(&body, binary.BigEndian, u32(8+len(pngs[e.size])))
		body.Write(pngs[e.size])
	}
	var out bytes.Buffer
	out.WriteString("icns")
	_ = binary.Write(&out, binary.BigEndian, u32(8+body.Len()))
	out.Write(body.Bytes())
	return out.Bytes()
}

// u32 is a length for the icon file headers; they are a few hundred KB.
func u32(n int) uint32 {
	if n < 0 || n > math.MaxUint32 {
		log.Fatalf("icon data too large: %d bytes", n)
	}
	return uint32(n) // #nosec G115 -- range checked above
}
