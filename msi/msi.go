// SPDX-License-Identifier: LGPL-2.1-or-later

// Package msi reads the tables of a Windows Installer (.msi) database: an
// OLE compound file whose streams hold a string pool and column-major tables.
// It is read-only and pure Go. The format is documented in the Windows
// Installer SDK ("Database Tables") and implemented openly by msitools/Wine.
package msi

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Table is one database table. Every value is a string; integers are decimal
// and a null integer or string is "".
type Table struct {
	Name string
	Cols []string
	Rows [][]string
}

// Col returns the index of the named column, or -1.
func (t *Table) Col(name string) int {
	for i, c := range t.Cols {
		if c == name {
			return i
		}
	}
	return -1
}

// DB is an opened database.
type DB struct {
	Tables map[string]*Table
}

const (
	typString  = 0x0800
	endOfChain = 0xFFFFFFFE
)

type ole struct {
	b        []byte
	secSize  int
	miniSize int
	cutoff   int
	fat      []uint32
	minifat  []uint32
	ministrm []byte
	dirs     []dirEnt
}

type dirEnt struct {
	name  string
	typ   byte
	left  uint32
	right uint32
	child uint32
	start uint32
	size  uint32
}

func (o *ole) sector(n uint32) ([]byte, error) {
	off := (int(n) + 1) * o.secSize
	if off < 0 || off+o.secSize > len(o.b) {
		return nil, fmt.Errorf("msi: sector %d out of range", n)
	}
	return o.b[off : off+o.secSize], nil
}

func (o *ole) chain(start uint32, fat []uint32) ([]uint32, error) {
	var out []uint32
	for n := start; n != endOfChain; {
		if int(n) >= len(fat) || len(out) > len(fat) {
			return nil, errors.New("msi: bad sector chain")
		}
		out = append(out, n)
		n = fat[n]
	}
	return out, nil
}

func (o *ole) readBig(start uint32, size int) ([]byte, error) {
	ch, err := o.chain(start, o.fat)
	if err != nil {
		return nil, err
	}
	var out []byte
	for _, n := range ch {
		s, err := o.sector(n)
		if err != nil {
			return nil, err
		}
		out = append(out, s...)
	}
	if size > len(out) {
		return nil, errors.New("msi: stream shorter than its size")
	}
	return out[:size], nil
}

func (o *ole) readMini(start uint32, size int) ([]byte, error) {
	ch, err := o.chain(start, o.minifat)
	if err != nil {
		return nil, err
	}
	var out []byte
	for _, n := range ch {
		off := int(n) * o.miniSize
		if off+o.miniSize > len(o.ministrm) {
			return nil, errors.New("msi: mini sector out of range")
		}
		out = append(out, o.ministrm[off:off+o.miniSize]...)
	}
	if size > len(out) {
		return nil, errors.New("msi: mini stream shorter than its size")
	}
	return out[:size], nil
}

func (o *ole) read(d dirEnt) ([]byte, error) {
	if int(d.size) < o.cutoff {
		return o.readMini(d.start, int(d.size))
	}
	return o.readBig(d.start, int(d.size))
}

func openOLE(b []byte) (*ole, error) {
	if len(b) < 512 || string(b[:8]) != "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" {
		return nil, errors.New("msi: not an OLE compound file")
	}
	le := binary.LittleEndian
	o := &ole{b: b}
	o.secSize = 1 << le.Uint16(b[0x1E:])
	o.miniSize = 1 << le.Uint16(b[0x20:])
	o.cutoff = int(le.Uint32(b[0x38:]))
	if o.secSize < 512 || o.secSize > 1<<16 {
		return nil, errors.New("msi: bad sector size")
	}
	nfat := int(le.Uint32(b[0x2C:]))
	dirStart := le.Uint32(b[0x30:])
	mfStart := le.Uint32(b[0x3C:])
	difStart := le.Uint32(b[0x44:])
	ndif := int(le.Uint32(b[0x48:]))

	var fatSecs []uint32
	for i := 0; i < 109 && len(fatSecs) < nfat; i++ {
		fatSecs = append(fatSecs, le.Uint32(b[0x4C+4*i:]))
	}
	per := o.secSize/4 - 1
	for n, i := difStart, 0; i < ndif && n != endOfChain; i++ {
		s, err := o.sector(n)
		if err != nil {
			return nil, err
		}
		for j := 0; j < per && len(fatSecs) < nfat; j++ {
			fatSecs = append(fatSecs, le.Uint32(s[4*j:]))
		}
		n = le.Uint32(s[4*per:])
	}
	for _, n := range fatSecs {
		s, err := o.sector(n)
		if err != nil {
			return nil, err
		}
		for j := 0; j < o.secSize/4; j++ {
			o.fat = append(o.fat, le.Uint32(s[4*j:]))
		}
	}
	ch, err := o.chain(dirStart, o.fat)
	if err != nil {
		return nil, err
	}
	var raw []byte
	for _, n := range ch {
		s, err := o.sector(n)
		if err != nil {
			return nil, err
		}
		raw = append(raw, s...)
	}
	for i := 0; i+128 <= len(raw); i += 128 {
		e := raw[i : i+128]
		nl := int(le.Uint16(e[0x40:]))
		var name string
		if nl >= 2 && nl <= 64 {
			u := make([]uint16, nl/2-1)
			for j := range u {
				u[j] = le.Uint16(e[2*j:])
			}
			name = decodeName(u)
		}
		o.dirs = append(o.dirs, dirEnt{
			name: name, typ: e[0x42],
			left: le.Uint32(e[0x44:]), right: le.Uint32(e[0x48:]),
			child: le.Uint32(e[0x4C:]), start: le.Uint32(e[0x74:]),
			size: le.Uint32(e[0x78:]),
		})
	}
	if len(o.dirs) == 0 {
		return nil, errors.New("msi: empty directory")
	}
	// Mini FAT and mini stream (held in the root entry's stream).
	if mfStart != endOfChain {
		mf, err := o.readBig(mfStart, int(le.Uint32(b[0x40:]))*o.secSize)
		if err != nil {
			return nil, err
		}
		for j := 0; j+4 <= len(mf); j += 4 {
			o.minifat = append(o.minifat, le.Uint32(mf[j:]))
		}
	}
	root := o.dirs[0]
	if root.start != endOfChain {
		o.ministrm, err = o.readBig(root.start, int(root.size))
		if err != nil {
			return nil, err
		}
	}
	return o, nil
}

// decodeName undoes the Installer's compression of stream names (each
// 0x3800-0x4840 code unit packs one or two base-64 characters).
func decodeName(u []uint16) string {
	const alpha = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
	var sb strings.Builder
	for _, c := range u {
		switch {
		case c == 0x4840:
			sb.WriteByte('!') // table prefix
		case c >= 0x3800 && c < 0x4800:
			v := c - 0x3800
			sb.WriteByte(alpha[v&0x3F])
			sb.WriteByte(alpha[(v>>6)&0x3F])
		case c >= 0x4800 && c < 0x4840:
			sb.WriteByte(alpha[c-0x4800])
		default:
			sb.WriteString(string(utf16.Decode([]uint16{c})))
		}
	}
	return sb.String()
}

// streams maps decoded stream names to their directory entries.
func (o *ole) streams() map[string]dirEnt {
	out := map[string]dirEnt{}
	var walk func(i uint32, depth int)
	walk = func(i uint32, depth int) {
		if i >= uint32(len(o.dirs)) || depth > 4096 {
			return
		}
		d := o.dirs[i]
		walk(d.left, depth+1)
		if d.typ == 2 {
			out[d.name] = d
		}
		walk(d.right, depth+1)
	}
	walk(o.dirs[0].child, 0)
	return out
}

// Open parses an MSI database held in memory.
func Open(b []byte) (*DB, error) {
	o, err := openOLE(b)
	if err != nil {
		return nil, err
	}
	st := o.streams()
	get := func(name string) ([]byte, error) {
		d, ok := st[name]
		if !ok {
			return nil, fmt.Errorf("msi: missing stream %q", name)
		}
		return o.read(d)
	}
	pool, err := get("!_StringPool")
	if err != nil {
		return nil, err
	}
	data, err := get("!_StringData")
	if err != nil {
		return nil, err
	}
	strs, wide, err := parsePool(pool, data)
	if err != nil {
		return nil, err
	}
	str := func(i uint32) string {
		if i == 0 || int(i) >= len(strs) {
			return ""
		}
		return strs[i]
	}
	sw := 2
	if wide {
		sw = 3
	}

	// _Columns: column-major (table, number, name, attributes), 2 bytes each
	// except that string references may be wider.
	colRaw, err := get("!_Columns")
	if err != nil {
		return nil, err
	}
	type col struct {
		name string
		num  int
		typ  int
	}
	cols := map[string][]col{}
	rowSize := sw + 2 + sw + 2
	n := len(colRaw) / rowSize
	rd := func(off, w int) uint32 {
		if w == 3 {
			return uint32(colRaw[off]) | uint32(colRaw[off+1])<<8 | uint32(colRaw[off+2])<<16
		}
		return uint32(binary.LittleEndian.Uint16(colRaw[off:]))
	}
	for i := 0; i < n; i++ {
		tbl := str(rd(i*sw, sw))
		num := int(binary.LittleEndian.Uint16(colRaw[n*sw+i*2:])) & 0x7FFF
		name := str(rd(n*(sw+2)+i*sw, sw))
		typ := int(binary.LittleEndian.Uint16(colRaw[n*(sw+2+sw)+i*2:]))
		cols[tbl] = append(cols[tbl], col{name, num, typ})
	}

	db := &DB{Tables: map[string]*Table{}}
	for tn, cs := range cols {
		sort.Slice(cs, func(a, b int) bool { return cs[a].num < cs[b].num })
		raw, ok := st["!"+tn]
		if !ok {
			continue // empty table
		}
		tb, err := o.read(raw)
		if err != nil {
			return nil, err
		}
		widths := make([]int, len(cs))
		rs := 0
		for i, c := range cs {
			switch {
			case c.typ&typString != 0:
				widths[i] = sw
			case c.typ&0xFF == 4:
				widths[i] = 4
			default:
				widths[i] = 2
			}
			rs += widths[i]
		}
		t := &Table{Name: tn}
		for _, c := range cs {
			t.Cols = append(t.Cols, c.name)
		}
		nrows := 0
		if rs > 0 {
			nrows = len(tb) / rs
		}
		t.Rows = make([][]string, nrows)
		for r := range t.Rows {
			t.Rows[r] = make([]string, len(cs))
		}
		off := 0
		for ci, c := range cs {
			w := widths[ci]
			for r := 0; r < nrows; r++ {
				var v uint32
				switch w {
				case 2:
					v = uint32(binary.LittleEndian.Uint16(tb[off:]))
				case 3:
					v = uint32(tb[off]) | uint32(tb[off+1])<<8 | uint32(tb[off+2])<<16
				default:
					v = binary.LittleEndian.Uint32(tb[off:])
				}
				off += w
				switch {
				case c.typ&typString != 0:
					t.Rows[r][ci] = str(v)
				case v == 0:
					t.Rows[r][ci] = ""
				case w == 2:
					t.Rows[r][ci] = strconv.Itoa(int(v) - 0x8000)
				default:
					t.Rows[r][ci] = strconv.Itoa(int(int32(v - 0x80000000)))
				}
			}
		}
		db.Tables[tn] = t
	}
	return db, nil
}

func parsePool(pool, data []byte) (strs []string, wide bool, err error) {
	if len(pool) < 4 {
		return nil, false, errors.New("msi: short string pool")
	}
	wide = binary.LittleEndian.Uint32(pool)&0x80000000 != 0
	strs = []string{""}
	pos := 0
	for i := 4; i+4 <= len(pool); i += 4 {
		l := int(binary.LittleEndian.Uint16(pool[i:]))
		ref := binary.LittleEndian.Uint16(pool[i+2:])
		if l == 0 && ref != 0 {
			if i+8 > len(pool) {
				return nil, false, errors.New("msi: truncated long string entry")
			}
			l = int(ref)<<16 | int(binary.LittleEndian.Uint16(pool[i+4:]))
			i += 4
		}
		if pos+l > len(data) {
			return nil, false, errors.New("msi: string data too short")
		}
		strs = append(strs, string(data[pos:pos+l]))
		pos += l
	}
	return strs, wide, nil
}
