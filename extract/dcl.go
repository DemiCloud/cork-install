// SPDX-License-Identifier: LGPL-2.1-or-later

// PKWARE Data Compression Library "implode" decoder, as used by the Sierra
// setup archives. The format is public: the Huffman tables and the stream
// layout are those of zlib's contrib/blast (Mark Adler, zlib licence).

package extract

import (
	"errors"
	"fmt"
)

var errDCL = errors.New("dcl: corrupt stream")

type dclHuff struct {
	count  [16]int
	symbol []int
}

// dclBuild expands a table of (repeat-1)<<4|bitlength bytes into a canonical
// Huffman decoder.
func dclBuild(rep []byte) dclHuff {
	var h dclHuff
	var lens []int
	for _, b := range rep {
		for i := 0; i <= int(b>>4); i++ {
			lens = append(lens, int(b&15))
		}
	}
	for _, l := range lens {
		h.count[l]++
	}
	var offs [17]int
	for l := 1; l < 15; l++ {
		offs[l+1] = offs[l] + h.count[l]
	}
	h.symbol = make([]int, len(lens))
	for s, l := range lens {
		if l != 0 {
			h.symbol[offs[l]] = s
			offs[l]++
		}
	}
	return h
}

var (
	dclLit = dclBuild([]byte{11, 124, 8, 7, 28, 7, 188, 13, 76, 4, 10, 8, 12, 10, 12, 10, 8, 23, 8, 9, 7, 6, 7, 8, 7, 6, 55, 8, 23, 24, 12, 11, 7, 9, 11, 12, 6, 7, 22, 5, 7, 24, 6, 11, 9, 6, 7, 22, 7, 11, 38, 7, 9, 8, 25, 11, 8, 11, 9, 12, 8, 12, 5, 38, 5, 38, 5, 11, 7, 5, 6, 21, 6, 10, 53, 8, 7, 24, 10, 27, 44, 253, 253, 253, 252, 252, 252, 13, 12, 45, 12, 45, 12, 61, 12, 45, 44, 173})
	dclLen = dclBuild([]byte{2, 35, 36, 53, 38, 23})
	dclDst = dclBuild([]byte{2, 20, 53, 230, 247, 151, 248})

	dclBase  = [16]int{3, 2, 4, 5, 6, 7, 8, 9, 10, 12, 16, 24, 40, 72, 136, 264}
	dclExtra = [16]uint{0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8}
)

type dclBits struct {
	in  []byte
	pos int
	buf uint32
	n   uint
}

func (b *dclBits) get(k uint) (int, error) {
	for b.n < k {
		if b.pos >= len(b.in) {
			return 0, errDCL
		}
		b.buf |= uint32(b.in[b.pos]) << b.n
		b.pos++
		b.n += 8
	}
	v := int(b.buf & (1<<k - 1))
	b.buf >>= k
	b.n -= k
	return v, nil
}

func (b *dclBits) decode(h *dclHuff) (int, error) {
	code, first, idx := 0, 0, 0
	for l := 1; l < 16; l++ {
		bit, err := b.get(1)
		if err != nil {
			return 0, err
		}
		code |= bit ^ 1
		c := h.count[l]
		if code-c < first {
			return h.symbol[idx+code-first], nil
		}
		idx += c
		first += c
		first <<= 1
		code <<= 1
	}
	return 0, errDCL
}

// explodeDCL decompresses one DCL stream. It refuses to produce more than
// max bytes.
func explodeDCL(in []byte, max int) ([]byte, error) {
	if len(in) < 2 || in[0] > 1 || in[1] < 4 || in[1] > 6 {
		return nil, fmt.Errorf("dcl: bad header")
	}
	lit, dict := in[0] == 1, uint(in[1])
	b := &dclBits{in: in, pos: 2}
	var out []byte
	for {
		flag, err := b.get(1)
		if err != nil {
			return nil, err
		}
		if flag == 0 {
			var c int
			if lit {
				c, err = b.decode(&dclLit)
			} else {
				c, err = b.get(8)
			}
			if err != nil {
				return nil, err
			}
			if len(out) >= max {
				return nil, errors.New("dcl: output too large")
			}
			out = append(out, byte(c))
			continue
		}
		s, err := b.decode(&dclLen)
		if err != nil {
			return nil, err
		}
		x, err := b.get(dclExtra[s])
		if err != nil {
			return nil, err
		}
		n := dclBase[s] + x
		if n == 519 {
			return out, nil
		}
		sh := dict
		if n == 2 {
			sh = 2
		}
		d, err := b.decode(&dclDst)
		if err != nil {
			return nil, err
		}
		lo, err := b.get(sh)
		if err != nil {
			return nil, err
		}
		dist := d<<sh + lo + 1
		if dist > len(out) {
			return nil, errDCL
		}
		if len(out)+n > max {
			return nil, errors.New("dcl: output too large")
		}
		for i := 0; i < n; i++ {
			out = append(out, out[len(out)-dist])
		}
	}
}
