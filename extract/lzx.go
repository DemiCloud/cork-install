// SPDX-License-Identifier: LGPL-2.1-or-later

package extract

import (
	"errors"
	"fmt"
)

// LZX decoder for cabinet folders, written from the public LZX format
// description (MS-PATCH section 2.2 "LZX DELTA" without the delta parts, and
// the cabinet format notes). The whole folder is decoded into one buffer, so
// there is no sliding window: a match may reach back to the start of it.

const (
	lzxFrame       = 32768
	lzxMinMatch    = 2
	lzxNumChars    = 256
	lzxPreSyms     = 20
	lzxAlignedSyms = 8
	lzxLenSyms     = 249
	lzxMaxBits     = 16

	lzxVerbatim     = 1
	lzxAligned      = 2
	lzxUncompressed = 3
)

var (
	errLZX = errors.New("lzx: corrupt data")

	lzxExtra [51]uint8 // extra position bits per slot
	lzxBase  [52]int   // first position (offset+2) of each slot
)

func init() {
	for s := 0; s < 51; s++ {
		e := 0
		if s >= 4 {
			e = (s - 2) / 2
		}
		if e > 17 {
			e = 17
		}
		lzxExtra[s] = uint8(e)
		lzxBase[s+1] = lzxBase[s] + 1<<e
	}
}

func lzxSlots(windowBits int) (int, error) {
	switch windowBits {
	case 15:
		return 30, nil
	case 16:
		return 32, nil
	case 17:
		return 34, nil
	case 18:
		return 36, nil
	case 19:
		return 38, nil
	case 20:
		return 42, nil
	case 21:
		return 50, nil
	}
	return 0, fmt.Errorf("lzx: window size 2^%d not supported", windowBits)
}

// lzxTree is a canonical Huffman code (codes by length, then symbol).
type lzxTree struct {
	count [lzxMaxBits + 1]int
	syms  []uint16
}

func (t *lzxTree) build(lens []uint8) error {
	t.count = [lzxMaxBits + 1]int{}
	for _, l := range lens {
		t.count[l]++
	}
	t.count[0] = 0
	left := 1
	for l := 1; l <= lzxMaxBits; l++ {
		left <<= 1
		left -= t.count[l]
		if left < 0 {
			return errLZX // over-subscribed
		}
	}
	var offs [lzxMaxBits + 2]int
	for l := 1; l <= lzxMaxBits; l++ {
		offs[l+1] = offs[l] + t.count[l]
	}
	t.syms = make([]uint16, offs[lzxMaxBits+1])
	for s, l := range lens {
		if l != 0 {
			t.syms[offs[l]] = uint16(s)
			offs[l]++
		}
	}
	return nil
}

type lzxDec struct {
	in    []byte
	bp    int // next input byte
	buf   uint64
	nbits int
	pad   int // zero words supplied past the end of input

	out []byte

	slots       int
	main        [lzxNumChars + 8*50]uint8
	lenLens     [lzxLenSyms]uint8
	mainT, lenT lzxTree
	alignT      lzxTree
	r           [3]int
	blockType   int
	blockLeft   int
	intelSize   int32
	intelFrom   int // first frame translated, -1 if never
	headerRead  bool
	frames      int
}

func (d *lzxDec) need(n int) error {
	for d.nbits < n {
		var w uint64
		switch {
		case d.bp+1 < len(d.in):
			w = uint64(d.in[d.bp]) | uint64(d.in[d.bp+1])<<8
		case d.bp < len(d.in):
			w = uint64(d.in[d.bp])
		default:
			if d.pad++; d.pad > 4 {
				return errLZX
			}
		}
		d.bp += 2
		d.buf = d.buf<<16 | w
		d.nbits += 16
	}
	return nil
}

func (d *lzxDec) bits(n int) (int, error) {
	if n == 0 {
		return 0, nil
	}
	if err := d.need(n); err != nil {
		return 0, err
	}
	d.nbits -= n
	return int(d.buf>>uint(d.nbits)) & (1<<n - 1), nil
}

func (d *lzxDec) sym(t *lzxTree) (int, error) {
	code, first, idx := 0, 0, 0
	for l := 1; l <= lzxMaxBits; l++ {
		b, err := d.bits(1)
		if err != nil {
			return 0, err
		}
		code |= b
		c := t.count[l]
		if code-first < c {
			return int(t.syms[idx+code-first]), nil
		}
		idx += c
		first = (first + c) << 1
		code <<= 1
	}
	return 0, errLZX
}

// readLens reads delta-coded code lengths for lens[from:to] using a pre-tree.
func (d *lzxDec) readLens(lens []uint8, from, to int) error {
	var pl [lzxPreSyms]uint8
	for i := range pl {
		v, err := d.bits(4)
		if err != nil {
			return err
		}
		pl[i] = uint8(v)
	}
	var pt lzxTree
	if err := pt.build(pl[:]); err != nil {
		return err
	}
	for i := from; i < to; {
		z, err := d.sym(&pt)
		if err != nil {
			return err
		}
		run, val := 1, 0
		switch {
		case z == 17:
			n, err := d.bits(4)
			if err != nil {
				return err
			}
			run = n + 4
		case z == 18:
			n, err := d.bits(5)
			if err != nil {
				return err
			}
			run = n + 20
		case z == 19:
			n, err := d.bits(1)
			if err != nil {
				return err
			}
			run = n + 4
			if z, err = d.sym(&pt); err != nil {
				return err
			}
			if z > 16 {
				return errLZX
			}
			val = (int(lens[i]) - z + 17) % 17
		default:
			val = (int(lens[i]) - z + 17) % 17
		}
		if i+run > to {
			return errLZX
		}
		if z >= 17 && z != 19 {
			val = 0
		}
		for ; run > 0; run-- {
			lens[i] = uint8(val)
			i++
		}
	}
	return nil
}

// realign drops the bits left in the current 16-bit word.
func (d *lzxDec) realign() { d.nbits -= d.nbits % 16 }

func (d *lzxDec) blockHeader() error {
	if !d.headerRead {
		d.headerRead = true
		b, err := d.bits(1)
		if err != nil {
			return err
		}
		if b != 0 {
			hi, err := d.bits(16)
			if err != nil {
				return err
			}
			lo, err := d.bits(16)
			if err != nil {
				return err
			}
			d.intelSize = int32(uint32(hi)<<16 | uint32(lo))
		}
	}
	t, err := d.bits(3)
	if err != nil {
		return err
	}
	hi, err := d.bits(16)
	if err != nil {
		return err
	}
	lo, err := d.bits(8)
	if err != nil {
		return err
	}
	d.blockType, d.blockLeft = t, hi<<8|lo
	switch t {
	case lzxAligned:
		var al [lzxAlignedSyms]uint8
		for i := range al {
			v, err := d.bits(3)
			if err != nil {
				return err
			}
			al[i] = uint8(v)
		}
		if err := d.alignT.build(al[:]); err != nil {
			return err
		}
		fallthrough
	case lzxVerbatim:
		nm := lzxNumChars + 8*d.slots
		if err := d.readLens(d.main[:], 0, lzxNumChars); err != nil {
			return err
		}
		if err := d.readLens(d.main[:], lzxNumChars, nm); err != nil {
			return err
		}
		if err := d.readLens(d.lenLens[:], 0, lzxLenSyms); err != nil {
			return err
		}
		if d.main[0xE8] != 0 && d.intelFrom < 0 {
			d.intelFrom = d.frames
		}
		if err := d.mainT.build(d.main[:nm]); err != nil {
			return err
		}
		return d.lenT.build(d.lenLens[:])
	case lzxUncompressed:
		if d.intelFrom < 0 {
			d.intelFrom = d.frames
		}
		// pad to a 16-bit boundary: 1 to 16 bits
		if d.nbits%16 == 0 {
			if err := d.need(16); err != nil {
				return err
			}
			d.nbits -= 16
		} else {
			d.nbits -= d.nbits % 16
		}
		d.bp -= d.nbits / 8 // give back preloaded words
		d.nbits, d.buf = 0, 0
		if d.bp < 0 || d.bp+12 > len(d.in) {
			return errLZX
		}
		for i := range d.r {
			p := d.in[d.bp+4*i:]
			v := int(uint32(p[0]) | uint32(p[1])<<8 | uint32(p[2])<<16 | uint32(p[3])<<24)
			if v <= 0 {
				return errLZX
			}
			d.r[i] = v
		}
		d.bp += 12
		return nil
	}
	return errLZX
}

// lzxDecode decodes one folder. frames holds each CFDATA's compressed bytes
// (concatenated in in) and uncompressed size.
func lzxDecode(in []byte, sizes []int, windowBits int) ([]byte, error) {
	slots, err := lzxSlots(windowBits)
	if err != nil {
		return nil, err
	}
	total := 0
	for _, s := range sizes {
		total += s
	}
	d := &lzxDec{in: in, slots: slots, r: [3]int{1, 1, 1}, intelFrom: -1, out: make([]byte, 0, total)}
	target := 0
	for _, s := range sizes {
		target += s
		for len(d.out) < target {
			if d.blockLeft == 0 {
				if err := d.blockHeader(); err != nil {
					return nil, err
				}
				continue
			}
			var err error
			if d.blockType == lzxUncompressed {
				err = d.rawRun(target)
			} else {
				err = d.run(target)
			}
			if err != nil {
				return nil, err
			}
		}
		d.realign()
		d.frames++
	}
	d.e8(sizes)
	return d.out, nil
}

func (d *lzxDec) rawRun(target int) error {
	n := min(d.blockLeft, target-len(d.out))
	if d.bp+n > len(d.in) {
		return errLZX
	}
	d.out = append(d.out, d.in[d.bp:d.bp+n]...)
	d.bp += n
	d.blockLeft -= n
	if d.blockLeft == 0 && d.bp&1 != 0 {
		d.bp++ // pad byte after an odd-sized block
	}
	return nil
}

func (d *lzxDec) run(target int) error {
	nm := lzxNumChars + 8*d.slots
	for len(d.out) < target && d.blockLeft > 0 {
		s, err := d.sym(&d.mainT)
		if err != nil {
			return err
		}
		if s < lzxNumChars {
			d.out = append(d.out, byte(s))
			d.blockLeft--
			continue
		}
		if s >= nm {
			return errLZX
		}
		s -= lzxNumChars
		length := s&7 + lzxMinMatch
		if s&7 == 7 {
			f, err := d.sym(&d.lenT)
			if err != nil {
				return err
			}
			length += f
		}
		slot := s >> 3
		var off int
		switch slot {
		case 0:
			off = d.r[0]
		case 1:
			off = d.r[1]
			d.r[1] = d.r[0]
			d.r[0] = off
		case 2:
			off = d.r[2]
			d.r[2] = d.r[0]
			d.r[0] = off
		default:
			eb := int(lzxExtra[slot])
			var v int
			if d.blockType == lzxAligned && eb >= 3 {
				hi, err := d.bits(eb - 3)
				if err != nil {
					return err
				}
				al, err := d.sym(&d.alignT)
				if err != nil {
					return err
				}
				v = hi<<3 | al
			} else if v, err = d.bits(eb); err != nil {
				return err
			}
			off = lzxBase[slot] - 2 + v
			d.r[2], d.r[1], d.r[0] = d.r[1], d.r[0], off
		}
		if length > d.blockLeft || off <= 0 || off > len(d.out) {
			return errLZX
		}
		for i := 0; i < length; i++ {
			d.out = append(d.out, d.out[len(d.out)-off])
		}
		d.blockLeft -= length
	}
	return nil
}

// e8 undoes the x86 call-target preprocessing, frame by frame, on the
// finished output (matches refer to the preprocessed bytes, so this is last).
func (d *lzxDec) e8(sizes []int) {
	if d.intelSize == 0 || d.intelFrom < 0 {
		return
	}
	pos, cur := 0, 0
	for f, s := range sizes {
		if f >= d.intelFrom && f < 32768 && s > 10 {
			fr := d.out[pos : pos+s]
			c := cur
			for i := 0; i < s-10; {
				if fr[i] != 0xE8 {
					i++
					c++
					continue
				}
				i++
				abs := int32(uint32(fr[i]) | uint32(fr[i+1])<<8 | uint32(fr[i+2])<<16 | uint32(fr[i+3])<<24)
				if abs >= -int32(c) && abs < d.intelSize {
					rel := abs - int32(c)
					if abs < 0 {
						rel = abs + d.intelSize
					}
					fr[i], fr[i+1], fr[i+2], fr[i+3] = byte(rel), byte(rel>>8), byte(rel>>16), byte(rel>>24)
				}
				i += 4
				c += 5
			}
		}
		pos += s
		cur += s
	}
}
