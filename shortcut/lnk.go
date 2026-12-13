// SPDX-License-Identifier: LGPL-2.1-or-later

// Package shortcut parses Windows shell links (.lnk, MS-SHLLINK).
package shortcut

import (
	"bytes"
	"encoding/binary"
	"errors"
	"unicode/utf16"
)

// Link is the part of a shell link the recorder needs.
type Link struct {
	Target  string // LocalBasePath + CommonPathSuffix, when LinkInfo has them
	Args    string
	WorkDir string
	RelPath string
}

const (
	flagIDList   = 1 << 0
	flagLinkInfo = 1 << 1
	flagName     = 1 << 2
	flagRelPath  = 1 << 3
	flagWorkDir  = 1 << 4
	flagArgs     = 1 << 5
	flagIcon     = 1 << 6
	flagUnicode  = 1 << 7

	headerSize = 0x4C
)

var clsid = []byte{0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}

var errShort = errors.New("shortcut: truncated or malformed link")

// Parse reads a .lnk file. It never panics on malformed input.
func Parse(data []byte) (*Link, error) {
	if len(data) < headerSize || binary.LittleEndian.Uint32(data) != headerSize ||
		!bytes.Equal(data[4:20], clsid) {
		return nil, errors.New("shortcut: not a shell link")
	}
	flags := binary.LittleEndian.Uint32(data[0x14:])
	pos := headerSize
	var l Link

	if flags&flagIDList != 0 {
		if len(data)-pos < 2 {
			return nil, errShort
		}
		n := int(binary.LittleEndian.Uint16(data[pos:]))
		pos += 2
		if len(data)-pos < n {
			return nil, errShort
		}
		pos += n
	}

	if flags&flagLinkInfo != 0 {
		if len(data)-pos < 4 {
			return nil, errShort
		}
		size := int(binary.LittleEndian.Uint32(data[pos:]))
		if size < 28 || size > len(data)-pos {
			return nil, errShort
		}
		blk := data[pos : pos+size]
		if binary.LittleEndian.Uint32(blk[8:])&1 != 0 {
			base, err := cstr(blk, binary.LittleEndian.Uint32(blk[16:]))
			if err != nil {
				return nil, err
			}
			suffix, err := cstr(blk, binary.LittleEndian.Uint32(blk[24:]))
			if err != nil {
				return nil, err
			}
			l.Target = base + suffix
		}
		pos += size
	}

	// StringData, in file order: Name, RelativePath, WorkingDir,
	// Arguments, IconLocation.
	uni := flags&flagUnicode != 0
	for _, f := range []struct {
		flag uint32
		dst  *string
	}{
		{flagName, nil},
		{flagRelPath, &l.RelPath},
		{flagWorkDir, &l.WorkDir},
		{flagArgs, &l.Args},
		{flagIcon, nil},
	} {
		if flags&f.flag == 0 {
			continue
		}
		s, n, err := stringData(data[pos:], uni)
		if err != nil {
			return nil, err
		}
		pos += n
		if f.dst != nil {
			*f.dst = s
		}
	}
	return &l, nil
}

// cstr reads a NUL-terminated ANSI string at off inside blk.
func cstr(blk []byte, off uint32) (string, error) {
	if uint64(off) >= uint64(len(blk)) {
		return "", errShort
	}
	i := bytes.IndexByte(blk[off:], 0)
	if i < 0 {
		return "", errShort
	}
	return string(blk[off : int(off)+i]), nil
}

// stringData reads a u16 character count and that many characters
// (UTF-16LE or ANSI), returning the string and the bytes consumed.
func stringData(b []byte, uni bool) (string, int, error) {
	if len(b) < 2 {
		return "", 0, errShort
	}
	n := int(binary.LittleEndian.Uint16(b))
	w := 1
	if uni {
		w = 2
	}
	if len(b)-2 < n*w {
		return "", 0, errShort
	}
	raw := b[2 : 2+n*w]
	if !uni {
		return string(raw), 2 + n, nil
	}
	u := make([]uint16, n)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(raw[2*i:])
	}
	return string(utf16.Decode(u)), 2 + 2*n, nil
}
