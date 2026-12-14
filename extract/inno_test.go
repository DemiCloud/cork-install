// SPDX-License-Identifier: LGPL-2.1-or-later

package extract

import (
	"bytes"
	"compress/zlib"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"sort"
	"strings"
	"testing"
	"testing/fstest"
	"unicode/utf16"

	"github.com/ulikunitz/xz/lzma"
)

// ---- test-only Inno Setup writer (synthetic data only) ----

type twFile struct {
	dest  string
	data  []byte
	group int // chunk group
	kind  int // 0 normal, 1 uninstaller, 2 external
}

type twCfg struct {
	verStr   string
	v        innoVer
	comp     byte // 0 stored, 1 zlib, 2 bzip2, 3 lzma1, 4 lzma2
	slices   bool
	bare     bool // header in setup.0, no exe
	spd      uint32
	upper    bool // upper-case slice file names
	filter   bool // call-filter flag on every file
	enc      bool // EncryptionUsed option
	chunkEnc bool // ChunkEncrypted data flag
	lzmaEOS  bool // end marker on lzma1 chunks
	blockLZ  bool // compress header blocks
	files    []twFile

	spanChunk  int // chunk index split across two slices (-1 none)
	breakAt    int // start a new slice before this chunk (-1 none)
	badSum     bool
	badLoader  bool
	corrupt1   bool
	hugeFiles  bool
	chunkAdd   uint32
	chunkHuge  bool
	chunkMagic bool
}

type twBuf struct{ bytes.Buffer }

func (b *twBuf) u8(v byte) { b.WriteByte(v) }
func (b *twBuf) u32(v uint32) {
	var t [4]byte
	binary.LittleEndian.PutUint32(t[:], v)
	b.Write(t[:])
}
func (b *twBuf) u64(v uint64) {
	var t [8]byte
	binary.LittleEndian.PutUint64(t[:], v)
	b.Write(t[:])
}
func (b *twBuf) zeros(n int) { b.Write(make([]byte, n)) }
func (b *twBuf) str(s []byte) {
	b.u32(uint32(len(s)))
	b.Write(s)
}
func (b *twBuf) strs(n int) {
	for i := 0; i < n; i++ {
		b.str([]byte("ab"))
	}
}

func twEncodeName(s string, unicode bool) []byte {
	if unicode {
		u := utf16.Encode([]rune(s))
		out := make([]byte, 2*len(u))
		for i, c := range u {
			binary.LittleEndian.PutUint16(out[2*i:], c)
		}
		return out
	}
	var out []byte
	for _, r := range s {
		out = append(out, byte(r))
	}
	return out
}

func twStrCount(v innoVer) int {
	n := 12
	add := func(c bool, k int) {
		if c {
			n += k
		}
	}
	add(v.ge(5, 1, 13), 1)
	add(v.lt(5, 2, 5), 3)
	n += 7
	add(v.lt(5, 2, 5), 1)
	n += 4
	add(v.ge(5, 3, 8), 1)
	add(v.ge(5, 3, 10), 1)
	add(v.ge(5, 5, 0), 1)
	add(v.ge(5, 5, 6), 1)
	add(v.ge(5, 6, 1), 2)
	add(v.ge(6, 3, 0), 2)
	add(v.ge(5, 2, 5), 3)
	add(v.ge(5, 2, 1) && v.lt(5, 3, 10), 1)
	add(v.ge(5, 2, 5), 1)
	return n
}

func (c *twCfg) header(dataIdx map[int]int, nData int) []byte {
	v := c.v
	w := &twBuf{}
	w.strs(twStrCount(v))
	if !v.unicode {
		w.zeros(32)
	}
	nFile := uint32(len(c.files))
	if c.hugeFiles {
		nFile = 0x7fffffff
	}
	for _, n := range []uint32{1, 1, 1, 1, 1, 1, 1, nFile, uint32(nData), 0, 0, 0, 0, 0, 0, 0} {
		w.u32(n)
	}
	w.zeros(20)
	cols := 0
	if !v.geExt(6, 4, 0, 1) {
		cols = 2
	}
	if v.lt(5, 5, 7) {
		cols++
	}
	w.zeros(cols * 4)
	if v.ge(6, 0, 0) {
		w.zeros(9)
	}
	if v.ge(5, 5, 7) {
		w.zeros(1)
	}
	switch {
	case v.ge(6, 4, 0):
		w.zeros(48)
	case v.ge(5, 3, 9):
		w.zeros(28)
	default:
		w.zeros(24)
	}
	w.u64(0)
	spd := c.spd
	if spd == 0 {
		spd = 1
	}
	w.u32(spd)
	w.zeros(2)
	w.u8(0)
	if v.ge(5, 7, 0) {
		w.u8(0)
	}
	w.zeros(2)
	w.u8(c.comp)
	if v.lt(6, 3, 0) {
		w.zeros(2)
	}
	if v.ge(5, 2, 1) && v.lt(5, 3, 10) {
		w.zeros(8)
	}
	if v.ge(5, 3, 3) {
		w.zeros(2)
	}
	switch {
	case v.ge(5, 5, 0):
		w.zeros(8)
	case v.ge(5, 3, 6):
		w.zeros(4)
	}
	opts := innoOptionFlags(v)
	fb := make([]byte, innoFlagBytes(len(opts)))
	if c.enc {
		i := innoIndex(opts, "EncryptionUsed")
		fb[i/8] |= 1 << (i % 8)
	}
	w.Write(fb)

	// lists
	cond := func() { w.strs(6) }
	w.strs(2)
	w.strs(4)
	w.strs(1)
	w.strs(3)
	w.u32(0)
	if !v.unicode || v.lt(5, 3, 0) {
		w.u32(0)
	}
	w.zeros(16)
	if v.ge(5, 2, 3) {
		w.u8(0)
	}
	w.strs(2) // message
	w.u32(0)
	w.strs(1) // permission
	w.strs(4) // type
	w.zeros(20 + 10)
	w.strs(5) // component
	w.zeros(8 + 4 + 1 + 20 + 1 + 8)
	w.strs(6) // task
	w.zeros(4 + 1 + 20 + 1)
	w.strs(1) // directory
	cond()
	w.zeros(4 + 20 + 2 + 1)
	for i, f := range c.files {
		w.strs(1)
		w.str(twEncodeName(f.dest, v.unicode))
		w.strs(1)
		if v.ge(5, 2, 5) {
			w.strs(1)
		}
		cond()
		w.zeros(20)
		switch f.kind {
		case 2:
			w.u32(0xffffffff)
		default:
			w.u32(uint32(dataIdx[i]))
		}
		w.zeros(4 + 8 + 2 + 4)
		if f.kind == 1 {
			w.u8(1)
		} else {
			w.u8(0)
		}
	}
	return w.Bytes()
}

func twSum(v innoVer, b []byte) []byte {
	switch {
	case v.ge(6, 4, 0):
		s := sha256.Sum256(b)
		return s[:]
	case v.ge(5, 3, 9):
		s := sha1.Sum(b)
		return s[:]
	}
	s := md5.Sum(b)
	return s[:]
}

func twLZMA1(t *testing.T, b []byte, eos bool) []byte {
	var buf bytes.Buffer
	cfg := lzma.WriterConfig{DictCap: 1 << 16, EOSMarker: eos}
	if !eos {
		cfg.SizeInHeader, cfg.Size = true, int64(len(b))
	}
	w, err := cfg.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	return append(append([]byte(nil), raw[:5]...), raw[13:]...)
}

func twCompress(t *testing.T, comp byte, b []byte, eos bool) []byte {
	switch comp {
	case 1:
		var buf bytes.Buffer
		w := zlib.NewWriter(&buf)
		w.Write(b)
		w.Close()
		return buf.Bytes()
	case 3:
		return twLZMA1(t, b, eos)
	case 4:
		var buf bytes.Buffer
		w, err := lzma.Writer2Config{DictCap: 1 << 16}.NewWriter2(&buf)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(b)
		w.Close()
		return append([]byte{8}, buf.Bytes()...) // 2<<15 = 64 KiB dictionary
	}
	return b
}

func twBlock(t *testing.T, payload []byte, compress bool) []byte {
	if compress {
		payload = twLZMA1(t, payload, false)
	}
	var framed []byte
	for p := 0; p < len(payload); p += 4096 {
		d := payload[p:min(p+4096, len(payload))]
		var c [4]byte
		binary.LittleEndian.PutUint32(c[:], crc32.ChecksumIEEE(d))
		framed = append(append(framed, c[:]...), d...)
	}
	h := make([]byte, 9)
	binary.LittleEndian.PutUint32(h[4:], uint32(len(framed)))
	if compress {
		h[8] = 1
	}
	binary.LittleEndian.PutUint32(h, crc32.ChecksumIEEE(h[4:9]))
	return append(h, framed...)
}

func twPE(loader []byte) []byte {
	const rva = 0x1000
	rs := &twBuf{}
	hdr := func(ids int) {
		rs.zeros(12)
		rs.zeros(2)
		rs.u8(byte(ids))
		rs.u8(0)
	}
	hdr(1)
	rs.u32(10)
	rs.u32(0x80000000 | 0x18)
	hdr(1)
	rs.u32(11111)
	rs.u32(0x80000000 | 0x30)
	hdr(1)
	rs.u32(0)
	rs.u32(0x48)
	rs.u32(rva + 0x58)
	rs.u32(uint32(len(loader)))
	rs.zeros(8)
	rs.Write(loader)

	f := &twBuf{}
	f.Write(make([]byte, 0x40))
	copy(f.Bytes(), "MZ")
	binary.LittleEndian.PutUint32(f.Bytes()[0x3c:], 0x40)
	f.Write([]byte("PE\x00\x00"))
	f.Write([]byte{0x4c, 0x01, 1, 0}) // machine, one section
	f.zeros(12)
	f.Write([]byte{0xe0, 0, 0, 0}) // optional header size 224
	opt := make([]byte, 224)
	binary.LittleEndian.PutUint16(opt, 0x10b)
	binary.LittleEndian.PutUint32(opt[92:], 16)
	binary.LittleEndian.PutUint32(opt[112:], rva)
	binary.LittleEndian.PutUint32(opt[116:], uint32(rs.Len()))
	f.Write(opt)
	sec := make([]byte, 40)
	copy(sec, ".rsrc")
	binary.LittleEndian.PutUint32(sec[8:], uint32(rs.Len()))
	binary.LittleEndian.PutUint32(sec[12:], rva)
	binary.LittleEndian.PutUint32(sec[16:], uint32(rs.Len()))
	binary.LittleEndian.PutUint32(sec[20:], 0x200)
	f.Write(sec)
	f.zeros(0x200 - f.Len())
	f.Write(rs.Bytes())
	return f.Bytes()
}

func twLoader(c *twCfg, hdrOff, dataOff uint32) []byte {
	w := &twBuf{}
	w.WriteString(innoLoaderMagics[0])
	w.u32(1)
	w.zeros(4)
	w.u32(0)
	w.u32(0)
	w.u32(0)
	w.u32(hdrOff)
	w.u32(dataOff)
	crc := crc32.ChecksumIEEE(w.Bytes())
	if c.badLoader {
		crc ^= 1
	}
	w.u32(crc)
	return w.Bytes()
}

// innoEncode4108 and innoEncode5200 are the inverse call filters.
func innoEncode4108(b []byte) []byte {
	out := append([]byte(nil), b...)
	var a uint32
	left := 0
	off := uint32(5)
	for i := range out {
		if left == 0 {
			if out[i] == 0xe8 || out[i] == 0xe9 {
				a = ^off + 1
				left = 4
			}
		} else {
			o := out[i]
			s := byte(uint32(o) - a)
			a = (a + uint32(s)) >> 8
			out[i] = s
			left--
		}
		off++
	}
	return out
}

func innoEncode5200(b []byte, flip bool) []byte {
	out := append([]byte(nil), b...)
	var off uint32
	for i := 0; i < len(out); {
		c := out[i]
		i++
		off++
		if c != 0xe8 && c != 0xe9 {
			continue
		}
		if 0x10000-((off-1)%0x10000) < 5 {
			continue
		}
		if len(out)-i < 4 {
			return out
		}
		a := out[i : i+4]
		off += 4
		i += 4
		if a[3] != 0 && a[3] != 0xff {
			continue
		}
		rel := uint32(a[0]) | uint32(a[1])<<8 | uint32(a[2])<<16
		s := rel + off&0xffffff
		a[0], a[1], a[2] = byte(s), byte(s>>8), byte(s>>16)
		if flip && rel&0x800000 != 0 {
			a[3] = ^a[3]
		}
	}
	return out
}

// build returns the installer files, keyed by path.
func (c *twCfg) build(t *testing.T) fstest.MapFS {
	t.Helper()
	v := c.v
	type chunk struct {
		payload []byte
		files   []int
		offs    map[int]uint64
	}
	var chunks []*chunk
	byGroup := map[int]*chunk{}
	for i, f := range c.files {
		if f.kind != 0 {
			continue
		}
		ch := byGroup[f.group]
		if ch == nil {
			ch = &chunk{offs: map[int]uint64{}}
			byGroup[f.group] = ch
			chunks = append(chunks, ch)
		}
		stored := f.data
		if c.filter {
			switch {
			case v.lt(5, 2, 0):
				stored = innoEncode4108(f.data)
			case v.lt(5, 3, 9):
				stored = innoEncode5200(f.data, false)
			default:
				stored = innoEncode5200(f.data, true)
			}
		}
		ch.offs[i] = uint64(len(ch.payload))
		ch.payload = append(ch.payload, stored...)
		ch.files = append(ch.files, i)
	}

	// place chunks
	type place struct {
		first, last, off uint32
		size             uint64
	}
	places := make([]place, len(chunks))
	var region [][]byte // slice bodies (slices) or one region (embedded)
	region = append(region, nil)
	if c.slices {
		region[0] = make([]byte, 12)
	}
	for k, ch := range chunks {
		p := twCompress(t, c.comp, ch.payload, c.lzmaEOS)
		magic := innoChunkMagic
		if c.chunkMagic {
			magic = "zlb\x00"
		}
		data := append([]byte(magic), p...)
		places[k].size = uint64(len(p))
		if c.breakAt == k && c.slices {
			region = append(region, make([]byte, 12))
		}
		cur := len(region) - 1
		places[k].first = uint32(cur)
		places[k].off = uint32(len(region[cur]))
		if c.slices && c.spanChunk == k {
			h := len(data) / 2
			region[cur] = append(region[cur], data[:h]...)
			region = append(region, make([]byte, 12))
			cur++
			region[cur] = append(region[cur], data[h:]...)
		} else {
			region[cur] = append(region[cur], data...)
		}
		places[k].last = uint32(cur)
	}

	// data entries
	dataIdx := map[int]int{}
	d := &twBuf{}
	dflags := innoDataFlags(v)
	n := 0
	for k, ch := range chunks {
		for _, i := range ch.files {
			f := c.files[i]
			dataIdx[i] = n
			n++
			pl := places[k]
			d.u32(pl.first)
			d.u32(pl.last)
			d.u32(pl.off + c.chunkAdd)
			d.u64(ch.offs[i])
			d.u64(uint64(len(f.data)))
			size := pl.size
			if c.chunkHuge {
				size = 1 << 62
			}
			d.u64(size)
			sum := twSum(v, f.data)
			if c.badSum {
				sum[0] ^= 0xff
			}
			d.Write(sum)
			d.zeros(16)
			fl := make([]byte, innoFlagBytes(len(dflags)))
			set := func(name string) {
				j := innoIndex(dflags, name)
				fl[j/8] |= 1 << (j % 8)
			}
			if c.comp != 0 {
				set("ChunkCompressed")
			}
			if c.filter {
				set("CallInstructionOptimized")
			}
			if c.chunkEnc {
				set("ChunkEncrypted")
			}
			d.Write(fl)
			if v.ge(6, 3, 0) {
				d.u8(0)
			}
		}
	}

	b1 := twBlock(t, c.header(dataIdx, n), c.blockLZ)
	if c.corrupt1 {
		b1[len(b1)-3] ^= 0x55
	}
	b2 := twBlock(t, d.Bytes(), c.blockLZ)
	ver := make([]byte, 64)
	copy(ver, c.verStr)
	head := append(append(append([]byte(nil), ver...), b1...), b2...)

	fsys := fstest.MapFS{}
	if c.slices {
		for i, body := range region {
			binary.LittleEndian.PutUint32(body[8:], uint32(len(body)))
			copy(body, innoSliceMagics[1])
			var name string
			if c.spd <= 1 {
				name = fmt.Sprintf("setup-%d.bin", i+1)
			} else {
				name = fmt.Sprintf("setup-%d%c.bin", i/int(c.spd)+1, 'a'+rune(i%int(c.spd)))
			}
			if c.upper {
				name = strings.ToUpper(name)
			}
			fsys["disc/"+name] = &fstest.MapFile{Data: body}
		}
		if c.bare {
			fsys["disc/setup.0"] = &fstest.MapFile{Data: head}
		} else {
			pe := twPE(twLoader(c, 0, 0))
			pe = twPE(twLoader(c, uint32(len(pe)), 0))
			fsys["disc/setup.exe"] = &fstest.MapFile{Data: append(pe, head...)}
		}
		return fsys
	}
	pe := twPE(twLoader(c, 0, 0))
	hdrOff := uint32(len(pe))
	dataOff := hdrOff + uint32(len(head))
	pe = twPE(twLoader(c, hdrOff, dataOff))
	all := append(append(pe, head...), region[0]...)
	fsys["disc/setup.exe"] = &fstest.MapFile{Data: all}
	return fsys
}

func twNew(verStr string, comp byte) *twCfg {
	v, uni, err := innoParseVersion(append([]byte(verStr), 0))
	if err != nil {
		panic(err)
	}
	return &twCfg{
		verStr: verStr, comp: comp, spanChunk: -1, breakAt: -1,
		v: innoVer{v: v, unicode: uni || v >= innoPack(6, 3, 0, 0)},
	}
}

func twData(seed byte, n int) []byte {
	b := make([]byte, n)
	x := uint32(seed)*2654435761 + 1
	for i := range b {
		x = x*1664525 + 1013904223
		b[i] = byte(x >> 24)
	}
	return b
}

// twCode is x86-looking data: calls and jumps with small relative targets.
func twCode() []byte {
	var b []byte
	for i := 0; i < 40; i++ {
		b = append(b, 0x90, 0xe8, byte(i*7), byte(i), 0, 0)
		b = append(b, 0x55, 0xe9, byte(255-i), 0xff, 0xff, 0xff)
		b = append(b, 0xe8, 1, 2, 3, 4, 0x42)
	}
	return append(b, 0xe8, 1, 2) // short tail
}

func twRead(t *testing.T, x Extractor, name string) ([]byte, error) {
	t.Helper()
	rc, err := x.Open(name)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

// ---- tests ----

func TestInnoRoundTrip(t *testing.T) {
	text := bytes.Repeat([]byte("hello synthetic inno data. "), 300)
	mk := func(verStr string, comp byte, mod func(*twCfg)) func() *twCfg {
		return func() *twCfg {
			c := twNew(verStr, comp)
			c.files = []twFile{
				{dest: `{app}\readme.txt`, data: []byte("alice and bob"), group: 0},
				{dest: `{app}\Data\Level1.DAT`, data: text, group: 0},
				{dest: `{app}\bin\game.exe`, data: twData(7, 5000), group: 1},
				{dest: `{app}\empty.bin`, data: nil, group: 1},
				{dest: `{app}\unins000.exe`, kind: 1},
				{dest: `{src}\external.dat`, kind: 2},
			}
			if mod != nil {
				mod(c)
			}
			return c
		}
	}
	cases := []struct {
		name string
		cfg  func() *twCfg
		arch string
	}{
		{"5.5.0u stored embedded", mk("Inno Setup Setup Data (5.5.0) (u)", 0, nil), "disc/setup.exe"},
		{"5.5.0u zlib embedded", mk("Inno Setup Setup Data (5.5.0) (u)", 1, nil), "disc/setup.exe"},
		{"5.5.0u lzma1 no EOS", mk("Inno Setup Setup Data (5.5.0) (u)", 3, nil), "disc/setup.exe"},
		{"5.5.0u lzma1 EOS", mk("Inno Setup Setup Data (5.5.0) (u)", 3, func(c *twCfg) { c.lzmaEOS = true }), "disc/setup.exe"},
		{"5.5.0u lzma1 blocks", mk("Inno Setup Setup Data (5.5.0) (u)", 3, func(c *twCfg) { c.blockLZ = true }), "disc/setup.exe"},
		{"6.2.2u lzma2", mk("Inno Setup Setup Data (6.2.2) (u)", 4, nil), "disc/setup.exe"},
		{"6.2.2u slices", mk("Inno Setup Setup Data (6.2.2) (u)", 1, func(c *twCfg) { c.slices = true }), "disc/setup.exe"},
		{"6.4.0.1 sha256", mk("Inno Setup Setup Data (6.4.0.1)", 4, nil), "disc/setup.exe"},
		{"5.4.2 ansi zlib", mk("Inno Setup Setup Data (5.4.2)", 1, nil), "disc/setup.exe"},
		{"5.1.10 ansi lzma1 slices", mk("Inno Setup Setup Data (5.1.10)", 3, func(c *twCfg) { c.slices = true }), "disc/setup.exe"},
		{"5.4.2 slices upper case", mk("Inno Setup Setup Data (5.4.2)", 3, func(c *twCfg) { c.slices = true; c.upper = true }), "disc/setup.exe"},
		{"5.5.0u chunk spans slices", mk("Inno Setup Setup Data (5.5.0) (u)", 3, func(c *twCfg) { c.slices = true; c.spanChunk = 0 }), "disc/setup.exe"},
		{"5.5.0u two slices per disk", mk("Inno Setup Setup Data (5.5.0) (u)", 1, func(c *twCfg) { c.slices = true; c.breakAt = 1; c.spd = 2 }), "disc/setup.exe"},
		{"5.5.0u bare setup.0", mk("Inno Setup Setup Data (5.5.0) (u)", 1, func(c *twCfg) { c.slices = true; c.bare = true }), "disc/setup.0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.cfg()
			fsys := c.build(t)
			x, err := NewInno(fsys, tc.arch)
			if err != nil {
				t.Fatal(err)
			}
			list, err := x.List()
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, e := range list {
				names = append(names, e.Name)
			}
			if !sort.StringsAreSorted(names) || strings.Join(names, ",") != "Data/Level1.DAT,bin/game.exe,empty.bin,readme.txt" {
				t.Fatalf("names %v", names)
			}
			for _, f := range c.files {
				if f.kind != 0 {
					continue
				}
				name := strings.TrimPrefix(strings.ReplaceAll(f.dest, `\`, "/"), "{app}/")
				got, err := twRead(t, x, name)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if !bytes.Equal(got, f.data) {
					t.Fatalf("%s: content differs", name)
				}
			}
			// ASCII case-insensitive open, backslashes and leading slash.
			if got, err := twRead(t, x, `\DATA\level1.dat`); err != nil || len(got) != len(text) {
				t.Fatalf("case-insensitive open: %v", err)
			}
			if _, err := x.Open("missing.txt"); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("missing: %v", err)
			}
		})
	}
}

func TestInnoFilters(t *testing.T) {
	cases := []struct {
		name string
		ver  string
	}{
		{"4108", "Inno Setup Setup Data (5.1.10)"},
		{"5200", "Inno Setup Setup Data (5.4.2)"},
		{"5309", "Inno Setup Setup Data (5.5.0) (u)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := twNew(tc.ver, 1)
			c.filter = true
			code := twCode()
			c.files = []twFile{
				{dest: `{app}\a.exe`, data: code},
				{dest: `{app}\b.dll`, data: append(append([]byte(nil), code...), twData(3, 300)...)},
			}
			fsys := c.build(t)
			x, err := NewInno(fsys, "disc/setup.exe")
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range c.files {
				got, err := twRead(t, x, strings.TrimPrefix(f.dest, `{app}\`))
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, f.data) {
					t.Fatal("filter round trip differs")
				}
			}
		})
	}

	// Hand-computed: call at the start, address bytes 15 00 00 00 minus
	// the offset after them (5) gives 10 00 00 00.
	b := []byte{0xe8, 0x15, 0, 0, 0}
	innoUnfilter5200(b, false)
	if !bytes.Equal(b, []byte{0xe8, 0x10, 0, 0, 0}) {
		t.Fatalf("5200 vector: % x", b)
	}
	// With flipping, a negative result inverts the top byte.
	b = []byte{0xe8, 0x00, 0x00, 0x00, 0x00}
	innoUnfilter5200(b, true)
	if !bytes.Equal(b, []byte{0xe8, 0xfb, 0xff, 0xff, 0xff}) {
		t.Fatalf("5309 vector: % x", b)
	}
}

func TestInnoChecksumAndCRC(t *testing.T) {
	base := func() *twCfg {
		c := twNew("Inno Setup Setup Data (5.5.0) (u)", 1)
		c.files = []twFile{{dest: `{app}\a.txt`, data: []byte("alice")}}
		return c
	}
	t.Run("checksum mismatch", func(t *testing.T) {
		c := base()
		c.badSum = true
		x, err := NewInno(c.build(t), "disc/setup.exe")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x.Open("a.txt"); err == nil || !strings.Contains(err.Error(), "checksum") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("block CRC mismatch", func(t *testing.T) {
		c := base()
		c.corrupt1 = true
		if _, err := NewInno(c.build(t), "disc/setup.exe"); err == nil || !strings.Contains(err.Error(), "CRC") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("loader CRC mismatch", func(t *testing.T) {
		c := base()
		c.badLoader = true
		if _, err := NewInno(c.build(t), "disc/setup.exe"); err == nil || !strings.Contains(err.Error(), "CRC") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("bad chunk magic", func(t *testing.T) {
		c := base()
		c.chunkMagic = true
		x, err := NewInno(c.build(t), "disc/setup.exe")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x.Open("a.txt"); err == nil {
			t.Fatal("want error")
		}
	})
}

func TestInnoUnsupported(t *testing.T) {
	mk := func(mod func(*twCfg)) func(*testing.T) fstest.MapFS {
		return func(t *testing.T) fstest.MapFS {
			c := twNew("Inno Setup Setup Data (5.5.0) (u)", 1)
			c.files = []twFile{{dest: `{app}\a.txt`, data: []byte("alice")}}
			mod(c)
			return c.build(t)
		}
	}
	old := func(s string) func(*testing.T) fstest.MapFS {
		return func(*testing.T) fstest.MapFS {
			b := make([]byte, 128)
			copy(b, s)
			return fstest.MapFS{"disc/setup.0": &fstest.MapFile{Data: b}}
		}
	}
	cases := []struct {
		name string
		fs   func(*testing.T) fstest.MapFS
		arch string
	}{
		{"encrypted option", mk(func(c *twCfg) { c.enc = true }), "disc/setup.exe"},
		{"encrypted chunk", mk(func(c *twCfg) { c.chunkEnc = true }), "disc/setup.exe"},
		{"bzip2", mk(func(c *twCfg) { c.comp = 2 }), "disc/setup.exe"},
		{"inno 5.1.4", old("Inno Setup Setup Data (5.1.4)"), "disc/setup.0"},
		{"inno 4.2.6", old("Inno Setup Setup Data (4.2.6)"), "disc/setup.0"},
		{"inno 7", old("Inno Setup Setup Data (7.0.0) (u)"), "disc/setup.0"},
		{"old loader", func(*testing.T) fstest.MapFS {
			b := make([]byte, 128)
			copy(b, "MZ")
			copy(b[0x30:], "Inno")
			return fstest.MapFS{"disc/setup.exe": &fstest.MapFile{Data: b}}
		}, "disc/setup.exe"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewInno(tc.fs(t), tc.arch)
			if !errors.Is(err, ErrUnsupported) {
				t.Fatalf("got %v, want ErrUnsupported", err)
			}
		})
	}
}

func TestInnoHostile(t *testing.T) {
	base := func() *twCfg {
		c := twNew("Inno Setup Setup Data (5.5.0) (u)", 3)
		c.files = []twFile{{dest: `{app}\a.txt`, data: []byte("alice")}}
		return c
	}
	t.Run("huge counts", func(t *testing.T) {
		c := base()
		c.hugeFiles = true
		_, err := NewInno(c.build(t), "disc/setup.exe")
		if err == nil || errors.Is(err, ErrUnsupported) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("chunk offset outside slice embedded", func(t *testing.T) {
		c := base()
		c.chunkAdd = 1 << 30
		x, err := NewInno(c.build(t), "disc/setup.exe")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x.Open("a.txt"); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("chunk offset outside slice file", func(t *testing.T) {
		c := base()
		c.slices = true
		c.chunkAdd = 1 << 20
		x, err := NewInno(c.build(t), "disc/setup.exe")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x.Open("a.txt"); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("huge chunk size", func(t *testing.T) {
		c := base()
		c.chunkHuge = true
		x, err := NewInno(c.build(t), "disc/setup.exe")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x.Open("a.txt"); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("missing slice", func(t *testing.T) {
		c := base()
		c.slices = true
		fsys := c.build(t)
		delete(fsys, "disc/setup-1.bin")
		x, err := NewInno(fsys, "disc/setup.exe")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x.Open("a.txt"); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("truncated file", func(t *testing.T) {
		fsys := base().build(t)
		fsys["disc/setup.exe"].Data = fsys["disc/setup.exe"].Data[:300]
		if _, err := NewInno(fsys, "disc/setup.exe"); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("not inno", func(t *testing.T) {
		fsys := fstest.MapFS{"setup.exe": &fstest.MapFile{Data: []byte("plain text, not an executable")}}
		if _, err := NewInno(fsys, "setup.exe"); err == nil {
			t.Fatal("want error")
		}
	})
}

func TestInnoNames(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`{app}\a.txt`, "a.txt"},
		{`{app}\Sub\B.TXT`, "Sub/B.TXT"},
		{`{sys}\x.dll`, "sys/x.dll"},
		{`{userdocs}\d.txt`, "userdocs/d.txt"},
		{`{commonappdata}\Corp\f.ini`, "commonappdata/Corp/f.ini"},
		{`{app}\..\up.txt`, "up.txt"},
		{`{app}\sub\..\b.txt`, "b.txt"},
		{`{app}\.\x\.\y.txt`, "x/y.txt"},
		{`{app}\a{{b.txt`, "a{b.txt"},
		{`{app}\bad<name>?.txt`, "bad$name$$.txt"},
		{`{app}/fwd/slash.txt`, "fwd/slash.txt"},
		{`{app}\{cm:Name}\z.txt`, "cm/z.txt"},
		{`{app}`, ""},
	} {
		if got := innoMapName(tc.in); got != tc.want {
			t.Errorf("innoMapName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	t.Run("duplicates and ansi", func(t *testing.T) {
		c := twNew("Inno Setup Setup Data (5.4.2)", 1)
		c.files = []twFile{
			{dest: `{app}\Data\A.TXT`, data: []byte("one")},
			{dest: `{app}\data\a.txt`, data: []byte("two")},
			{dest: `{app}\DATA\a.txt`, data: []byte("three")},
			{dest: "{app}\\caf\u00e9.txt", data: []byte("latin")},
			{dest: "{app}\\euro\u0080.txt", data: []byte("euro")},
		}
		x, err := NewInno(c.build(t), "disc/setup.exe")
		if err != nil {
			t.Fatal(err)
		}
		list, _ := x.List()
		var names []string
		for _, e := range list {
			names = append(names, e.Name)
		}
		want := []string{"DATA/a.txt#2", "Data/A.TXT", "café.txt", "data/a.txt#1", "euro€.txt"}
		if strings.Join(names, "|") != strings.Join(want, "|") {
			t.Fatalf("names %q, want %q", names, want)
		}
		for name, data := range map[string]string{"Data/A.TXT": "one", "data/a.txt#1": "two", "DATA/a.txt#2": "three", "café.txt": "latin"} {
			got, err := twRead(t, x, name)
			if err != nil || string(got) != data {
				t.Fatalf("%s: %q %v", name, got, err)
			}
		}
	})

	t.Run("unicode names", func(t *testing.T) {
		c := twNew("Inno Setup Setup Data (6.2.2) (u)", 4)
		c.files = []twFile{{dest: `{app}\données\日本.txt`, data: []byte("x")}}
		x, err := NewInno(c.build(t), "disc/setup.exe")
		if err != nil {
			t.Fatal(err)
		}
		if got, err := twRead(t, x, "données/日本.txt"); err != nil || string(got) != "x" {
			t.Fatalf("%q %v", got, err)
		}
	})
}

func TestInnoMultiChunkSets(t *testing.T) {
	c := twNew("Inno Setup Setup Data (5.5.0) (u)", 3)
	for i := 0; i < 6; i++ {
		c.files = append(c.files, twFile{
			dest: fmt.Sprintf(`{app}\f%d.bin`, i), data: twData(byte(i), 2000+i*100), group: i / 2,
		})
	}
	for _, slices := range []bool{false, true} {
		c.slices = slices
		x, err := NewInno(c.build(t), "disc/setup.exe")
		if err != nil {
			t.Fatal(err)
		}
		// Reverse order exercises the one-chunk cache.
		for i := len(c.files) - 1; i >= 0; i-- {
			got, err := twRead(t, x, fmt.Sprintf("f%d.bin", i))
			if err != nil || !bytes.Equal(got, c.files[i].data) {
				t.Fatalf("slices=%v f%d: %v", slices, i, err)
			}
		}
	}
}
