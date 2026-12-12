// SPDX-License-Identifier: LGPL-2.1-or-later

// InstallShield "ISc(" cabinet extractor (InstallShield 3/5/6 era,
// dataN.cab with optional dataN.hdr). The format is documented by the
// unshield project (MIT licence, Copyright (c) 2003 David Eriksson), which
// this reader was written against.
//
// Supported: header in dataN.hdr or in dataN.cab, files spread over several
// whole volumes, compressed (chunked raw deflate), obfuscated and stored
// files, MD5 check for descriptors that carry one (major >= 6). Not
// supported: files split across volumes, UTF-16 headers (major >= 17).

package extract

import (
	"bytes"
	"compress/flate"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
)

const (
	isSig        = 0x28635349
	isSplit      = 1
	isObfuscated = 2
	isCompressed = 4
	isInvalid    = 8
	isMaxChunk   = 1 << 20
)

type isFile struct {
	name       string
	flags      int
	size, comp int64
	off        int64
	md5        []byte // nil when the descriptor has none
	volume     int    // 0 = look up by index range
	index      int
}

type isVolRange struct{ first, last int }

// InstallShield reads an ISc( cabinet set.
type InstallShield struct {
	fsys   fs.FS
	dir    string // directory of the archive
	prefix string // "data" for data1.cab
	major  int
	files  []isFile
	byName map[string]int
	ranges map[int]isVolRange // v5 volume ranges, lazily filled
}

func isMajor(version uint32) int {
	switch version >> 24 {
	case 1:
		return int(version>>12) & 0xf
	case 2, 4:
		m := int(version & 0xffff)
		if m != 0 {
			m /= 100
		}
		return m
	}
	return -1
}

func isReadAt(fsys fs.FS, name string, off int64, n int) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b := make([]byte, n)
	if ra, ok := f.(io.ReaderAt); ok {
		if _, err := ra.ReadAt(b, off); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		return b, nil
	}
	if _, err := io.CopyN(io.Discard, f, off); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if _, err := io.ReadFull(f, b); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return b, nil
}

// NewInstallShield opens the set that archive (dataN.cab or dataN.hdr)
// belongs to.
func NewInstallShield(fsys fs.FS, archive string) (*InstallShield, error) {
	archive = strings.TrimPrefix(strings.ReplaceAll(archive, "\\", "/"), "/")
	dir, base := path.Split(archive)
	stem := base
	if i := strings.LastIndexByte(base, '.'); i >= 0 {
		stem = base[:i]
	}
	ext := strings.ToLower(strings.TrimPrefix(base[len(stem):], "."))
	if ext != "cab" && ext != "hdr" {
		return nil, fmt.Errorf("installshield: %q is not a .cab or .hdr", archive)
	}
	s := &InstallShield{fsys: fsys, dir: dir, ranges: map[int]isVolRange{}}
	s.prefix = strings.TrimRight(stem, "0123456789")
	hdr := dir + stem + ".hdr"
	if _, err := fs.Stat(fsys, hdr); err != nil {
		if ext == "hdr" {
			return nil, err
		}
		hdr = dir + stem + ".cab"
	}
	if err := s.parse(hdr); err != nil {
		return nil, fmt.Errorf("installshield: %w", err)
	}
	return s, nil
}

func (s *InstallShield) parse(hdr string) error {
	ch, err := isReadAt(s.fsys, hdr, 0, 20)
	if err != nil {
		return err
	}
	if binary.LittleEndian.Uint32(ch) != isSig {
		return errors.New("bad signature")
	}
	version := binary.LittleEndian.Uint32(ch[4:])
	cdo := int64(binary.LittleEndian.Uint32(ch[12:]))
	cds := int(binary.LittleEndian.Uint32(ch[16:]))
	s.major = isMajor(version)
	if s.major < 0 {
		return fmt.Errorf("unknown version %#x", version)
	}
	if s.major >= 17 {
		return fmt.Errorf("%w: UTF-16 header (version %#x)", ErrUnsupported, version)
	}
	if cds < 0x30 || cds > 1<<28 {
		return errors.New("bad descriptor size")
	}
	// The descriptor size does not cover the file table; read what the
	// descriptor itself says it needs.
	b, err := isReadAt(s.fsys, hdr, cdo, 0x30)
	if err != nil {
		return err
	}
	need := cds
	for _, o := range []int{0x14, 0x18} {
		if n := int(binary.LittleEndian.Uint32(b[0xc:])) + int(binary.LittleEndian.Uint32(b[o:])); n > need {
			need = n
		}
	}
	if s.major >= 6 {
		if n := int(binary.LittleEndian.Uint32(b[0xc:])) + int(binary.LittleEndian.Uint32(b[0x2c:])) +
			int(binary.LittleEndian.Uint32(b[0x28:]))*0x57; n > need {
			need = n
		}
	}
	if need > 1<<28 {
		return errors.New("bad descriptor size")
	}
	if st, err := fs.Stat(s.fsys, hdr); err == nil && cdo+int64(need) > st.Size() {
		need = int(st.Size() - cdo)
	}
	if b, err = isReadAt(s.fsys, hdr, cdo, need); err != nil {
		return err
	}
	if s.major < 6 {
		// File descriptors can sit past the extent the header fields give
		// (seen on a 3 KiB data1.cab); grow the read to cover them.
		ft, nd, nf := int(binary.LittleEndian.Uint32(b[0xc:])), int(binary.LittleEndian.Uint32(b[0x1c:])), int(binary.LittleEndian.Uint32(b[0x28:]))
		if nd >= 0 && nd <= 1<<20 && nf >= 0 && nf <= 1<<20 {
			want := need
			for i := 0; i < nf; i++ {
				o := ft + 4*(nd+i)
				if o < 0 || o+4 > len(b) {
					break
				}
				if n := ft + int(binary.LittleEndian.Uint32(b[o:])) + 0x3a; n > want && n <= 1<<28 {
					want = n
				}
			}
			if st, err := fs.Stat(s.fsys, hdr); err == nil && cdo+int64(want) > st.Size() {
				want = int(st.Size() - cdo)
			}
			if want > len(b) {
				if b, err = isReadAt(s.fsys, hdr, cdo, want); err != nil {
					return err
				}
			}
		}
	}
	u32 := func(o int) int {
		if o < 0 || o+4 > len(b) {
			return -1
		}
		return int(binary.LittleEndian.Uint32(b[o:]))
	}
	ftoff, dirs, nfiles, fto2 := u32(0xc), u32(0x1c), u32(0x28), u32(0x2c)
	if ftoff < 0 || dirs < 0 || nfiles < 0 || dirs > 1<<20 || nfiles > 1<<20 {
		return errors.New("bad file table")
	}
	str := func(rel int) (string, error) {
		o := ftoff + rel
		if rel < 0 || o >= len(b) {
			return "", errors.New("string out of range")
		}
		e := bytes.IndexByte(b[o:], 0)
		if e < 0 {
			return "", errors.New("unterminated string")
		}
		return string(b[o : o+e]), nil
	}
	dnames := make([]string, dirs)
	for i := range dnames {
		if dnames[i], err = str(u32(ftoff + 4*i)); err != nil {
			return err
		}
	}
	s.byName = map[string]int{}
	seen := map[string]bool{}
	for i := 0; i < nfiles; i++ {
		var f isFile
		var nameOff, dirIdx int
		if s.major >= 6 {
			o := ftoff + fto2 + i*0x57
			if fto2 < 0 || o+0x57 > len(b) {
				return errors.New("file descriptor out of range")
			}
			d := b[o : o+0x57]
			f.flags = int(binary.LittleEndian.Uint16(d))
			f.size = int64(binary.LittleEndian.Uint64(d[2:]))
			f.comp = int64(binary.LittleEndian.Uint64(d[0xa:]))
			f.off = int64(binary.LittleEndian.Uint64(d[0x12:]))
			f.md5 = d[0x1a : 0x1a+16]
			nameOff = int(binary.LittleEndian.Uint32(d[0x3a:]))
			dirIdx = int(binary.LittleEndian.Uint16(d[0x3e:]))
			f.volume = int(binary.LittleEndian.Uint16(d[0x55:]))
		} else {
			rel := u32(ftoff + 4*(dirs+i))
			o := ftoff + rel
			if rel < 0 || o+0x3a > len(b) {
				return errors.New("file descriptor out of range")
			}
			d := b[o : o+0x3a]
			nameOff = int(binary.LittleEndian.Uint32(d))
			dirIdx = int(binary.LittleEndian.Uint16(d[4:]))
			f.flags = int(binary.LittleEndian.Uint16(d[8:]))
			f.size = int64(binary.LittleEndian.Uint32(d[0xa:]))
			f.comp = int64(binary.LittleEndian.Uint32(d[0xe:]))
			f.off = int64(binary.LittleEndian.Uint32(d[0x26:]))
			if s.major == 5 {
				f.md5 = d[0x2a : 0x2a+16]
			}
		}
		f.index = i
		if f.flags&isInvalid != 0 || f.off == 0 {
			continue
		}
		name, err := str(nameOff)
		if err != nil {
			return err
		}
		if dirIdx >= dirs {
			return errors.New("directory index out of range")
		}
		full := name
		if dnames[dirIdx] != "" {
			full = dnames[dirIdx] + "\\" + name
		}
		f.name = strings.TrimLeft(strings.ReplaceAll(full, "\\", "/"), "/")
		// The same directory and name can recur in different file groups
		// (e.g. per-language copies); later ones get "#<index>" appended.
		if _, dup := seen[fold(f.name)]; dup {
			f.name += "#" + strconv.Itoa(i)
		}
		seen[fold(f.name)] = true
		s.files = append(s.files, f)
	}
	sort.SliceStable(s.files, func(i, j int) bool { return s.files[i].name < s.files[j].name })
	for i, f := range s.files {
		s.byName[fold(f.name)] = i
	}
	return nil
}

func (s *InstallShield) List() ([]Entry, error) {
	out := make([]Entry, len(s.files))
	for i, f := range s.files {
		out[i] = Entry{Name: f.name, Size: f.size}
	}
	return out, nil
}

func (s *InstallShield) volName(v int) string { return fmt.Sprintf("%s%s%d.cab", s.dir, s.prefix, v) }

// volumeOf returns the volume number whose data holds f.
func (s *InstallShield) volumeOf(f *isFile) (int, error) {
	if f.volume > 0 {
		return f.volume, nil
	}
	for v := 1; v < 1000; v++ {
		r, ok := s.ranges[v]
		if !ok {
			b, err := isReadAt(s.fsys, s.volName(v), 20, 40)
			if err != nil {
				return 0, fmt.Errorf("installshield: volume %d for %q: %w", v, f.name, err)
			}
			r = isVolRange{int(binary.LittleEndian.Uint32(b[8:])), int(binary.LittleEndian.Uint32(b[12:]))}
			s.ranges[v] = r
		}
		if f.index >= r.first && f.index <= r.last {
			return v, nil
		}
	}
	return 0, fmt.Errorf("installshield: no volume holds %q", f.name)
}

func (s *InstallShield) Open(name string) (io.ReadCloser, error) {
	i, ok := s.byName[fold(strings.TrimLeft(strings.ReplaceAll(name, "\\", "/"), "/"))]
	if !ok {
		return nil, fs.ErrNotExist
	}
	f := &s.files[i]
	if f.flags&isSplit != 0 {
		return nil, fmt.Errorf("%w: installshield file %q is split across volumes", ErrUnsupported, f.name)
	}
	v, err := s.volumeOf(f)
	if err != nil {
		return nil, err
	}
	size := f.comp
	if f.flags&isCompressed == 0 {
		size = f.size
	}
	if size < 0 || size > 1<<31 {
		return nil, fmt.Errorf("installshield: %q: bad size", f.name)
	}
	raw, err := isReadAt(s.fsys, s.volName(v), f.off, int(size))
	if err != nil {
		return nil, err
	}
	if f.flags&isObfuscated != 0 {
		for k, c := range raw {
			c ^= 0xd5
			c = c>>2 | c<<6
			raw[k] = c - byte(k%0x47)
		}
	}
	out := raw
	if f.flags&isCompressed != 0 {
		out = make([]byte, 0, f.size)
		for p := 0; p < len(raw); {
			if p+2 > len(raw) {
				return nil, fmt.Errorf("installshield: %q: truncated chunk header", f.name)
			}
			n := int(binary.LittleEndian.Uint16(raw[p:]))
			p += 2
			if p+n > len(raw) {
				return nil, fmt.Errorf("installshield: %q: truncated chunk", f.name)
			}
			chunk, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(raw[p:p+n])), isMaxChunk))
			if err != nil {
				return nil, fmt.Errorf("installshield: %q: %w", f.name, err)
			}
			out = append(out, chunk...)
			p += n
		}
	}
	if int64(len(out)) != f.size {
		return nil, fmt.Errorf("installshield: %q: got %d bytes, want %d", f.name, len(out), f.size)
	}
	if s.major >= 6 && f.md5 != nil {
		if sum := md5.Sum(out); !bytes.Equal(sum[:], f.md5) {
			return nil, fmt.Errorf("installshield: %q: md5 mismatch", f.name)
		}
	}
	return io.NopCloser(bytes.NewReader(out)), nil
}
