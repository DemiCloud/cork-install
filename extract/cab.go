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
	"sort"
	"strings"
)

// Cab reads a single Microsoft cabinet (.cab). Stored (NONE) and MSZIP
// folders work; LZX and Quantum folders list but fail to open with
// ErrUnsupported. Cabinet sets spanning several files are refused.
type Cab struct {
	data    []byte
	folders []cabFolder
	files   []cabFile
	byName  map[string]int // folded name -> index into files, -1 if ambiguous
	cbData  int            // per-block reserve
	cache   map[int][]byte // decoded folders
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
		if fl.folder >= 0xFFFD {
			return nil, fmt.Errorf("cab: %w: file continues in another cabinet", ErrUnsupported)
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
	out := make([]Entry, len(c.files))
	for i, f := range c.files {
		out[i] = Entry{Name: f.name, Size: int64(f.size)}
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

// folder decodes a whole folder (cached).
func (c *Cab) folder(i int) ([]byte, error) {
	if b, ok := c.cache[i]; ok {
		return b, nil
	}
	fo := c.folders[i]
	method := int(fo.comp & 0xff)
	if method != cabNone && method != cabMSZip && method != cabLZX {
		return nil, fmt.Errorf("cab: %w: compression type %d", ErrUnsupported, method)
	}
	var out, lzxIn []byte
	var lzxSizes []int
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
		if len(out)+cu > cabMaxFolder {
			return nil, errors.New("cab: folder too large")
		}
		if method == cabLZX {
			lzxIn = append(lzxIn, blk...)
			lzxSizes = append(lzxSizes, cu)
		} else if method == cabNone {
			if cb != cu {
				return nil, errors.New("cab: stored block size mismatch")
			}
			out = append(out, blk...)
		} else {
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
		off = body + cb
	}
	if method == cabLZX {
		var err error
		if out, err = lzxDecode(lzxIn, lzxSizes, int(fo.comp>>8)&0x1f); err != nil {
			return nil, fmt.Errorf("cab: %w", err)
		}
	}
	c.cache[i] = out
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
