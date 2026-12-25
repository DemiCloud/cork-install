// SPDX-License-Identifier: LGPL-2.1-or-later

package extract

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"
)

// Cab reads a single Microsoft cabinet (.cab). Stored (NONE) and MSZIP
// folders work; LZX and Quantum folders list but fail to open with
// ErrUnsupported. A cabinet whose files continue in another cabinet opens
// only as part of a CabSet.
type Cab struct {
	data    []byte
	folders []cabFolder
	files   []cabFile
	byName  map[string]int // folded name -> index into files, -1 if ambiguous
	cbData  int            // per-block reserve
	cache   map[int][]byte // decoded folders
	prev    string         // previous cabinet's name, "" if none
	next    string         // next cabinet's name, "" if none
	hasPrev bool           // the first folder continues from the previous cabinet
	hasNext bool           // the last folder continues in the next cabinet
	spans   bool           // some file continues across a cabinet boundary
	link    *CabSet        // set that resolves spanned folders, nil when alone
}

type cabFolder struct {
	off    uint32
	blocks uint16
	comp   uint16
}

type cabFile struct {
	name   string
	size   uint32
	uoff   uint32
	folder uint16

	fromPrev, toNext bool // the file's data crosses a cabinet boundary
}

const (
	cabMaxFolder = 1 << 30 // decoded size cap per folder
	cabHdr       = 36

	cabNone   = 0
	cabMSZip  = 1
	cabQuant  = 2
	cabLZX    = 3
	cabFlagRs = 4
)

func le16(b []byte) int { return int(binary.LittleEndian.Uint16(b)) }
func le32(b []byte) int { return int(binary.LittleEndian.Uint32(b)) }

// NewCab reads the cabinet archive inside fsys.
func NewCab(fsys fs.FS, archive string) (*Cab, error) {
	if fsys == nil {
		return nil, fmt.Errorf("cab: no source filesystem")
	}
	f, err := fsys.Open(strings.TrimPrefix(archive, "/"))
	if err != nil {
		return nil, fmt.Errorf("cab: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("cab: %w", err)
	}
	c, err := parseCab(data)
	if err != nil {
		return nil, err
	}
	if c.spans || c.hasPrev || c.hasNext {
		return nil, fmt.Errorf("cab: %w: file continues in another cabinet", ErrUnsupported)
	}
	return c, nil
}

// newCabIn is NewCab without the spanning refusal, for use in a CabSet.
func newCabIn(fsys fs.FS, archive string) (*Cab, error) {
	f, err := fsys.Open(strings.TrimPrefix(archive, "/"))
	if err != nil {
		return nil, fmt.Errorf("cab: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("cab: %w", err)
	}
	return parseCab(data)
}

func parseCab(d []byte) (*Cab, error) {
	bad := func(what string) (*Cab, error) { return nil, fmt.Errorf("cab: malformed (%s)", what) }
	if len(d) < cabHdr || string(d[:4]) != "MSCF" {
		return bad("signature")
	}
	if d[25] != 1 || d[24] > 3 {
		return bad("version")
	}
	coffFiles, nFolders, nFiles, flags := le32(d[16:]), le16(d[26:]), le16(d[28:]), le16(d[30:])
	c := &Cab{data: d, byName: map[string]int{}, cache: map[int][]byte{}}
	off, cbFolder := cabHdr, 0
	if flags&cabFlagRs != 0 {
		if len(d) < cabHdr+4 {
			return bad("reserve")
		}
		off = cabHdr + 4 + le16(d[36:])
		cbFolder, c.cbData = int(d[38]), int(d[39])
	}
	c.hasPrev, c.hasNext = flags&1 != 0, flags&2 != 0
	for _, bit := range []int{1, 2} { // previous, next cabinet: name and disk strings
		if flags&bit == 0 {
			continue
		}
		for i := 0; i < 2; i++ {
			if off > len(d) {
				return bad("strings")
			}
			z := bytes.IndexByte(d[off:], 0)
			if z < 0 {
				return bad("strings")
			}
			if i == 0 && bit == 1 {
				c.prev = string(d[off : off+z])
			} else if i == 0 {
				c.next = string(d[off : off+z])
			}
			off += z + 1
		}
	}
	for i := 0; i < nFolders; i++ {
		if off+8+cbFolder > len(d) {
			return bad("folder table")
		}
		c.folders = append(c.folders, cabFolder{uint32(le32(d[off:])), uint16(le16(d[off+4:])), uint16(le16(d[off+6:]))})
		off += 8 + cbFolder
	}
	off = coffFiles
	for i := 0; i < nFiles; i++ {
		if off < 0 || off+16 > len(d) {
			return bad("file table")
		}
		fl := cabFile{size: uint32(le32(d[off:])), uoff: uint32(le32(d[off+4:])), folder: uint16(le16(d[off+8:]))}
		switch fl.folder {
		case 0xFFFD: // continued from the previous cabinet
			fl.folder, fl.fromPrev, c.spans = 0, true, true
		case 0xFFFF: // from the previous cabinet and on into the next
			fl.folder, fl.fromPrev, fl.toNext, c.spans = 0, true, true, true
		case 0xFFFE: // continued into the next cabinet
			fl.folder, fl.toNext, c.spans = uint16(max(len(c.folders)-1, 0)), true, true
		}
		if int(fl.folder) >= len(c.folders) {
			return bad("file folder index")
		}
		z := bytes.IndexByte(d[off+16:], 0)
		if z < 0 {
			return bad("file name")
		}
		name := strings.ReplaceAll(string(d[off+16:off+16+z]), "\\", "/")
		name = strings.TrimLeft(name, "/")
		for _, el := range strings.Split(name, "/") {
			if el == ".." || el == "." || el == "" {
				return bad("file name path")
			}
		}
		fl.name = name
		off += 16 + z + 1
		if fl.fromPrev { // listed by the cabinet where the file starts
			c.files = append(c.files, fl)
			continue
		}
		if _, dup := c.byName[fold(name)]; dup {
			c.byName[fold(name)] = -1
		} else {
			c.byName[fold(name)] = len(c.files)
		}
		c.files = append(c.files, fl)
	}
	return c, nil
}

// List returns the files sorted by name.
func (c *Cab) List() ([]Entry, error) {
	out := make([]Entry, 0, len(c.files))
	for _, f := range c.files {
		if !f.fromPrev {
			out = append(out, Entry{Name: f.name, Size: int64(f.size)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Open returns the named file (ASCII case-insensitive).
func (c *Cab) Open(name string) (io.ReadCloser, error) {
	i, ok := c.byName[fold(strings.TrimLeft(strings.ReplaceAll(name, "\\", "/"), "/"))]
	if !ok {
		return nil, fs.ErrNotExist
	}
	if i < 0 {
		return nil, fmt.Errorf("cab: %q matches several entries", name)
	}
	f := c.files[i]
	buf, err := c.folder(int(f.folder))
	if err != nil {
		return nil, err
	}
	end := uint64(f.uoff) + uint64(f.size)
	if end > uint64(len(buf)) {
		return nil, fmt.Errorf("cab: %q runs past its folder", f.name)
	}
	return io.NopCloser(bytes.NewReader(buf[f.uoff:end])), nil
}

// prevCab and nextCab find the neighbouring cabinets of a spanned folder.
func (c *Cab) prevCab() *Cab { return c.neighbour(c.prev) }
func (c *Cab) nextCab() *Cab { return c.neighbour(c.next) }

func (c *Cab) neighbour(name string) *Cab {
	if c.link == nil {
		return nil
	}
	return c.link.byCab[fold(path.Base(strings.ReplaceAll(name, "\\", "/")))]
}

type cabSeg struct {
	c *Cab
	f cabFolder
}

// folder decodes a whole folder (cached). A folder that runs across
// cabinets is decoded once, from its first cabinet, as one stream.
func (c *Cab) folder(i int) ([]byte, error) {
	head := c
	// A hostile set can chain prev/next names into a cycle; no chain is
	// longer than the set.
	limit := 1
	if c.link != nil {
		limit = len(c.link.cabs)
	}
	for hops := 0; i == 0 && head.hasPrev; hops++ {
		p := head.prevCab()
		if p == nil || len(p.folders) == 0 {
			return nil, fmt.Errorf("cab: %w: folder continues from missing cabinet %q", ErrUnsupported, head.prev)
		}
		if hops >= limit {
			return nil, fmt.Errorf("cab: %w: cabinet chain loops at %q", ErrUnsupported, head.prev)
		}
		head, i = p, len(p.folders)-1
	}
	if b, ok := head.cache[i]; ok {
		return b, nil
	}
	segs := []cabSeg{{head, head.folders[i]}}
	for cur, ci := head, i; ci == len(cur.folders)-1 && cur.hasNext; {
		n := cur.nextCab()
		if n == nil || len(n.folders) == 0 {
			return nil, fmt.Errorf("cab: %w: folder continues in missing cabinet %q", ErrUnsupported, cur.next)
		}
		if len(segs) > limit {
			return nil, fmt.Errorf("cab: %w: cabinet chain loops at %q", ErrUnsupported, cur.next)
		}
		segs = append(segs, cabSeg{n, n.folders[0]})
		cur, ci = n, 0
	}
	out, err := decodeSegs(segs)
	if err != nil {
		return nil, err
	}
	head.cache[i] = out
	return out, nil
}

func decodeSegs(segs []cabSeg) ([]byte, error) {
	method := int(segs[0].f.comp & 0xff)
	if method != cabNone && method != cabMSZip && method != cabLZX {
		return nil, fmt.Errorf("cab: %w: compression type %d", ErrUnsupported, method)
	}
	var out, lzxIn, carry []byte
	var lzxSizes []int
	for _, sg := range segs {
		c, fo := sg.c, sg.f
		if int(fo.comp&0xff) != method {
			return nil, errors.New("cab: spanned folder changes compression")
		}
		off := int(fo.off)
		for n := 0; n < int(fo.blocks); n++ {
			if off < 0 || off+8+c.cbData > len(c.data) {
				return nil, errors.New("cab: truncated data block")
			}
			sum, cb, cu := uint32(le32(c.data[off:])), le16(c.data[off+4:]), le16(c.data[off+6:])
			body := off + 8 + c.cbData
			if body+cb > len(c.data) {
				return nil, errors.New("cab: truncated data block")
			}
			blk := c.data[body : body+cb]
			if sum != 0 && cabSum(c.data[off+4:off+8], cabSum(blk, 0)) != sum {
				return nil, errors.New("cab: data block checksum mismatch")
			}
			off = body + cb
			if carry != nil { // the rest of a block that began in the previous cabinet
				blk = append(carry, blk...)
				carry = nil
			}
			if cu == 0 { // block continues in the next cabinet
				carry = append([]byte(nil), blk...)
				continue
			}
			if len(out)+cu > cabMaxFolder {
				return nil, errors.New("cab: folder too large")
			}
			switch method {
			case cabLZX:
				lzxIn = append(lzxIn, blk...)
				lzxSizes = append(lzxSizes, cu)
			case cabNone:
				if len(blk) != cu {
					return nil, errors.New("cab: stored block size mismatch")
				}
				out = append(out, blk...)
			default:
				if len(blk) < 2 || blk[0] != 'C' || blk[1] != 'K' {
					return nil, errors.New("cab: bad MSZIP block signature")
				}
				var dict []byte
				if len(out) > 0 {
					dict = out[max(0, len(out)-32768):]
				}
				r := flate.NewReaderDict(bytes.NewReader(blk[2:]), dict)
				start := len(out)
				out = append(out, make([]byte, cu)...)
				if _, err := io.ReadFull(r, out[start:]); err != nil {
					return nil, fmt.Errorf("cab: MSZIP block: %w", err)
				}
			}
		}
	}
	if carry != nil {
		return nil, errors.New("cab: data block continues past the last cabinet")
	}
	if method == cabLZX {
		var err error
		if out, err = lzxDecode(lzxIn, lzxSizes, int(segs[0].f.comp>>8)&0x1f); err != nil {
			return nil, fmt.Errorf("cab: %w", err)
		}
	}
	return out, nil
}

// cabSum is the cabinet checksum: XOR of little-endian words, with a
// trailing partial word assembled most significant byte first.
func cabSum(b []byte, sum uint32) uint32 {
	for len(b) >= 4 {
		sum ^= binary.LittleEndian.Uint32(b)
		b = b[4:]
	}
	var t uint32
	switch len(b) {
	case 3:
		t = uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
	case 2:
		t = uint32(b[0])<<8 | uint32(b[1])
	case 1:
		t = uint32(b[0])
	}
	return sum ^ t
}
