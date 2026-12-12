// SPDX-License-Identifier: LGPL-2.1-or-later

package extract

import (
	"bytes"
	"math/rand"
	"testing"
	"testing/fstest"
)

type lzxBits struct {
	out []byte
	acc uint32
	n   int
}

func (w *lzxBits) put(v, n int) {
	for i := n - 1; i >= 0; i-- {
		w.acc = w.acc<<1 | uint32(v>>uint(i)&1)
		if w.n++; w.n == 16 {
			w.out = append(w.out, byte(w.acc), byte(w.acc>>8))
			w.acc, w.n = 0, 0
		}
	}
}

func (w *lzxBits) align() {
	for w.n != 0 {
		w.put(0, 1)
	}
}

// canon returns canonical code values for the given lengths.
func canon(lens []int) []int {
	codes := make([]int, len(lens))
	code := 0
	for l := 1; l <= lzxMaxBits; l++ {
		for s, sl := range lens {
			if sl == l {
				codes[s] = code
				code++
			}
		}
		code <<= 1
	}
	return codes
}

// lens writes lens[] delta-coded from prev through a complete pre-tree
// (symbols 0-14 at 4 bits, 15-16 at 5 bits).
func (w *lzxBits) lens(lens, prev []int) {
	pl := make([]int, 20)
	for i := range pl {
		switch {
		case i < 15:
			pl[i] = 4
		case i < 17:
			pl[i] = 5
		}
		w.put(pl[i], 4)
	}
	pc := canon(pl)
	for i, v := range lens {
		z := (prev[i] - v + 17) % 17
		w.put(pc[z], pl[z])
	}
}

// lzxEncode writes one verbatim block (window 2^15), every main symbol 9
// bits, matches of length 2..8 only, cut into 32 KiB frames. It returns the
// compressed bytes of each frame.
func lzxEncode(data []byte, rnd *rand.Rand) [][]byte {
	w := &lzxBits{}
	w.put(0, 1) // no E8 translation
	w.put(1, 3) // verbatim
	w.put(len(data)>>8, 16)
	w.put(len(data)&255, 8)
	ml := make([]int, 256+8*30)
	for i := range ml {
		ml[i] = 9
		if i >= 256 && i < 272 {
			ml[i] = 8
		}
	}
	w.lens(ml[:256], make([]int, 256))
	w.lens(ml[256:], make([]int, 240))
	w.lens(make([]int, lzxLenSyms), make([]int, lzxLenSyms))
	mc := canon(ml)
	var frames [][]byte
	cut := func() {
		w.align()
		frames = append(frames, w.out)
		w.out = nil
	}
	for pos := 0; pos < len(data); {
		end := min(pos+lzxFrame, len(data))
		for pos < end {
			best, boff := 0, 0
			if rnd.Intn(3) != 0 {
				for off := 1; off <= min(pos, 600); off++ {
					l := 0
					for l < 8 && pos+l < end && data[pos+l-off] == data[pos+l] {
						l++
					}
					if l > best {
						best, boff = l, off
					}
				}
			}
			if best < 2 {
				w.put(mc[data[pos]], 9)
				pos++
				continue
			}
			f := boff + 2
			slot := 3
			for lzxBase[slot+1] <= f {
				slot++
			}
			sym := 256 + slot<<3 | best - 2
			w.put(mc[sym], ml[sym])
			w.put(f-lzxBase[slot], int(lzxExtra[slot]))
			pos += best
		}
		cut()
	}
	return frames
}

func lzxData() []byte {
	r := rand.New(rand.NewSource(1))
	d := make([]byte, 70000)
	for i := range d {
		if i > 50 && r.Intn(2) == 0 {
			d[i] = d[i-1-r.Intn(40)]
		} else {
			d[i] = byte(r.Intn(256))
		}
	}
	return d
}

func TestLZXVerbatim(t *testing.T) {
	data := lzxData()
	fr := lzxEncode(data, rand.New(rand.NewSource(2)))
	var in []byte
	var sizes []int
	for i, f := range fr {
		in = append(in, f...)
		sizes = append(sizes, min(lzxFrame, len(data)-i*lzxFrame))
	}
	got, err := lzxDecode(in, sizes, 15)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("decoded data differs")
	}
}

func TestLZXUncompressed(t *testing.T) {
	data := make([]byte, 101)
	for i := range data {
		data[i] = byte(i * 7)
	}
	w := &lzxBits{}
	w.put(0, 1)
	w.put(3, 3)
	w.put(0, 16)
	w.put(len(data), 8)
	w.align()
	w.out = append(w.out, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0)
	w.out = append(w.out, data...)
	w.out = append(w.out, 0) // pad odd block
	got, err := lzxDecode(w.out, []int{len(data)}, 15)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("decoded data differs")
	}
}

func TestLZXCab(t *testing.T) {
	data := lzxData()
	x, err := NewCab(fstest.MapFS{"a.cab": {Data: makeCab([]tfile{{"a\\x.bin", data}}, 0x0f03, false)}}, "a.cab")
	if err != nil {
		t.Fatal(err)
	}
	r, err := x.Open("A/X.BIN")
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	b.ReadFrom(r)
	if !bytes.Equal(b.Bytes(), data) {
		t.Fatal("cab content differs")
	}
}

func TestLZXCorrupt(t *testing.T) {
	r := rand.New(rand.NewSource(5))
	for i := 0; i < 200; i++ {
		in := make([]byte, r.Intn(300))
		r.Read(in)
		lzxDecode(in, []int{lzxFrame, 100}, 15) // must not panic
	}
}
