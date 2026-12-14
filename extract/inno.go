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
	"hash"
	"hash/crc32"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"
	"sync"
	"unicode/utf16"

	"github.com/ulikunitz/xz/lzma"
)

// Limits on what a hostile installer may make the reader allocate.
const (
	innoMaxList  = 65536     // entries in any list
	innoMaxBlock = 64 << 20  // decompressed header or data-entry block
	innoMaxChunk = 256 << 20 // decompressed chunk, and any one file
	innoMaxRes   = 4096      // loader resource
)

var (
	errInnoShort = errors.New("truncated or oversized field")

	innoLoaderMagics = [2]string{
		"rDlPtS\xcd\xe6\xd7{\x0b*",
		"nS5W7dT\x83\xaa\x1b\x0fj",
	}
	innoSliceMagics = [2]string{"idska16\x1a", "idska32\x1a"}
	innoChunkMagic  = "zlb\x1a"
)

// innoVer is a version packed as a<<24|b<<16|c<<8|d.
type innoVer struct {
	v       uint32
	unicode bool
}

func innoPack(a, b, c, d uint32) uint32 { return a<<24 | b<<16 | c<<8 | d }

func (v innoVer) ge(a, b, c uint32) bool       { return v.v >= innoPack(a, b, c, 0) }
func (v innoVer) lt(a, b, c uint32) bool       { return v.v < innoPack(a, b, c, 0) }
func (v innoVer) geExt(a, b, c, d uint32) bool { return v.v >= innoPack(a, b, c, d) }
func (v innoVer) is(a, b, c, d uint32) bool    { return v.v == innoPack(a, b, c, d) }

// innoData is one data entry: where a file's bytes live.
type innoData struct {
	first, last, chunkOff uint32
	fileOff, fileSize     uint64
	chunkSize             uint64
	sum                   []byte // kind byte (1 MD5, 2 SHA-1, 3 SHA-256, 0 CRC32) then digest
	compressed            bool
	filter                bool
	encrypted             bool
}

type innoFile struct {
	name string
	loc  int
}

type innoSlice struct {
	name string
	base int64 // file offset of slice position 0
	end  int64 // slice length
}

type innoChunk struct {
	first, last, off uint32
	size             uint64
	compressed       bool
}

// Inno reads the files of an Inno Setup installer (5.1.5 and later).
type Inno struct {
	fsys    fs.FS
	archive string
	dir     string
	stem    string
	size    int64
	dataOff int64 // 0 = data in setup-N.bin
	spd     uint32
	comp    byte
	ver     innoVer
	data    []innoData
	files   []innoFile
	byName  map[string]int
	entries []Entry

	mu     sync.Mutex
	slices map[uint32]innoSlice
	ckey   innoChunk
	cbuf   []byte
}

// NewInno opens the installer archive (setup.exe, or a bare setup.0 /
// setup-0.bin header file) of an Inno Setup installation.
func NewInno(fsys fs.FS, archive string) (Extractor, error) {
	if fsys == nil {
		return nil, fmt.Errorf("inno: no source filesystem")
	}
	archive = strings.TrimLeft(strings.ReplaceAll(archive, "\\", "/"), "/")
	st, err := fs.Stat(fsys, archive)
	if err != nil {
		return nil, fmt.Errorf("inno: %w", err)
	}
	x := &Inno{fsys: fsys, archive: archive, size: st.Size(), slices: map[uint32]innoSlice{}}
	x.dir = path.Dir(archive)
	base := path.Base(archive)
	x.stem = base
	if i := strings.LastIndexByte(base, '.'); i > 0 {
		x.stem = base[:i]
	}
	x.stem = strings.TrimSuffix(x.stem, "-0")
	if err := x.load(); err != nil {
		return nil, fmt.Errorf("inno: %w", err)
	}
	return x, nil
}

func (x *Inno) readAt(off int64, n int) ([]byte, error) {
	if off < 0 || n < 0 || off > x.size || int64(n) > x.size-off {
		return nil, fmt.Errorf("read of %d bytes at %d: %w", n, off, errInnoShort)
	}
	return isReadAt(x.fsys, x.archive, off, n)
}

type innoRC struct {
	io.Reader
	c io.Closer
}

func (r *innoRC) Close() error { return r.c.Close() }

// innoSection opens name and returns a reader over [off, off+n).
func innoSection(fsys fs.FS, name string, off, n int64) (io.ReadCloser, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	if ra, ok := f.(io.ReaderAt); ok {
		return &innoRC{io.NewSectionReader(ra, off, n), f}, nil
	}
	if sk, ok := f.(io.Seeker); ok {
		if _, err := sk.Seek(off, io.SeekStart); err != nil {
			f.Close()
			return nil, err
		}
		return &innoRC{io.LimitReader(f, n), f}, nil
	}
	if _, err := io.CopyN(io.Discard, f, off); err != nil {
		f.Close()
		return nil, err
	}
	return &innoRC{io.LimitReader(f, n), f}, nil
}

func innoU32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }

// ---- loader ----

func (x *Inno) load() error {
	head, err := x.readAt(0, int(min(x.size, 0x40)))
	if err != nil {
		return err
	}
	if len(head) >= 0x34 && innoU32(head[0x30:]) == 0x6f6e6e49 { // "Inno"
		return fmt.Errorf("%w: loader older than Inno Setup 5.1.5", ErrUnsupported)
	}
	var hdrOff int64
	switch {
	case len(head) >= 2 && head[0] == 'M' && head[1] == 'Z':
		res, err := x.findLoaderResource()
		if err != nil {
			return err
		}
		hdrOff, x.dataOff, err = x.parseLoader(res)
		if err != nil {
			return err
		}
	case bytes.HasPrefix(head, []byte("Inno Setup Setup Data")):
		hdrOff = 0
	default:
		return errors.New("not an Inno Setup installer")
	}
	vb, err := x.readAt(hdrOff, 64)
	if err != nil {
		return fmt.Errorf("version string: %w", err)
	}
	base, unicode, err := innoParseVersion(vb)
	if err != nil {
		return err
	}
	blk1, next, err := x.readBlock(hdrOff + 64)
	if err != nil {
		return fmt.Errorf("header block: %w", err)
	}
	blk2, _, err := x.readBlock(next)
	if err != nil {
		return fmt.Errorf("data entry block: %w", err)
	}
	var firstErr error
	for _, cand := range innoCandidates(base) {
		v := innoVer{v: cand, unicode: unicode || cand >= innoPack(6, 3, 0, 0)}
		res, err := x.tryParse(blk1, blk2, v)
		if err == nil {
			x.ver = v
			return x.adopt(res)
		}
		if errors.Is(err, ErrUnsupported) {
			return err
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// innoCandidates lists the data versions that share one version string.
func innoCandidates(v uint32) []uint32 {
	d := v & 0xff
	switch v &^ 0xff {
	case innoPack(5, 5, 0, 0):
		return []uint32{v, innoPack(5, 5, 6, d)}
	case innoPack(5, 5, 7, 0):
		return []uint32{v, innoPack(5, 6, 0, d), innoPack(5, 6, 1, d)}
	}
	return []uint32{v}
}

func innoParseVersion(b []byte) (v uint32, unicode bool, err error) {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	s := string(b)
	if !strings.HasPrefix(s, "Inno Setup Setup Data") {
		return 0, false, fmt.Errorf("bad version string %q", s)
	}
	group := ""
	for rest := s; ; {
		i := strings.IndexByte(rest, '(')
		if i < 0 {
			break
		}
		j := strings.IndexByte(rest[i:], ')')
		if j < 0 {
			break
		}
		g := rest[i+1 : i+j]
		if g == "u" {
			unicode = true
		} else if g != "" && g[0] >= '0' && g[0] <= '9' {
			group = g
		}
		rest = rest[i+j+1:]
	}
	if group == "" {
		return 0, false, fmt.Errorf("bad version string %q", s)
	}
	var p [4]uint32
	parts := strings.Split(group, ".")
	if len(parts) < 3 || len(parts) > 4 {
		return 0, false, fmt.Errorf("bad version %q", group)
	}
	for i, f := range parts {
		if f == "" || len(f) > 3 {
			return 0, false, fmt.Errorf("bad version %q", group)
		}
		for _, ch := range f {
			if ch < '0' || ch > '9' {
				return 0, false, fmt.Errorf("bad version %q", group)
			}
			p[i] = p[i]*10 + uint32(ch-'0')
		}
		if p[i] > 255 {
			return 0, false, fmt.Errorf("bad version %q", group)
		}
	}
	v = innoPack(p[0], p[1], p[2], p[3])
	if v < innoPack(5, 1, 5, 0) {
		return 0, false, fmt.Errorf("%w: Inno Setup %s (before 5.1.5)", ErrUnsupported, group)
	}
	if v >= innoPack(7, 0, 0, 0) {
		return 0, false, fmt.Errorf("%w: Inno Setup %s", ErrUnsupported, group)
	}
	return v, unicode, nil
}

func (x *Inno) parseLoader(b []byte) (hdrOff, dataOff int64, err error) {
	if len(b) < 44 {
		return 0, 0, errors.New("loader header too short")
	}
	if string(b[:12]) != innoLoaderMagics[0] && string(b[:12]) != innoLoaderMagics[1] {
		return 0, 0, errors.New("bad loader magic")
	}
	if rev := innoU32(b[12:]); rev != 1 {
		return 0, 0, fmt.Errorf("%w: loader revision %d", ErrUnsupported, rev)
	}
	if crc32.ChecksumIEEE(b[:40]) != innoU32(b[40:]) {
		return 0, 0, errors.New("loader header CRC mismatch")
	}
	hdrOff, dataOff = int64(innoU32(b[32:])), int64(innoU32(b[36:]))
	if hdrOff+64 > x.size {
		return 0, 0, errors.New("loader header offset outside file")
	}
	if dataOff > x.size {
		return 0, 0, errors.New("loader data offset outside file")
	}
	return hdrOff, dataOff, nil
}

// findLoaderResource returns RT_RCDATA 11111 (first language) of the PE.
func (x *Inno) findLoaderResource() ([]byte, error) {
	b, err := x.readAt(0, 64)
	if err != nil {
		return nil, err
	}
	pe := int64(innoU32(b[0x3c:]))
	h, err := x.readAt(pe, 24)
	if err != nil || string(h[:4]) != "PE\x00\x00" {
		return nil, errors.New("bad PE header")
	}
	nsec := int(binary.LittleEndian.Uint16(h[6:]))
	osz := int(binary.LittleEndian.Uint16(h[20:]))
	if nsec == 0 || nsec > 96 || osz < 96 || osz > 1024 {
		return nil, errors.New("bad PE header")
	}
	opt, err := x.readAt(pe+24, osz)
	if err != nil {
		return nil, err
	}
	dd := 96
	switch binary.LittleEndian.Uint16(opt) {
	case 0x10b:
	case 0x20b:
		dd = 112
	default:
		return nil, errors.New("bad PE optional header")
	}
	if osz < dd+24 || innoU32(opt[dd-4:]) < 3 {
		return nil, errors.New("PE has no resource directory")
	}
	rva, rsz := innoU32(opt[dd+16:]), innoU32(opt[dd+20:])
	sec, err := x.readAt(pe+24+int64(osz), nsec*40)
	if err != nil {
		return nil, err
	}
	toFile := func(r uint32) (int64, bool) {
		for i := 0; i < nsec; i++ {
			s := sec[i*40:]
			va, raw, ptr := innoU32(s[12:]), innoU32(s[16:]), innoU32(s[20:])
			if r >= va && r-va < raw {
				return int64(ptr) + int64(r-va), true
			}
		}
		return 0, false
	}
	base, ok := toFile(rva)
	if !ok || rsz == 0 {
		return nil, errors.New("PE has no resource directory")
	}
	rd := func(off uint32, n int) ([]byte, error) {
		if uint64(off)+uint64(n) > uint64(rsz) {
			return nil, errors.New("resource entry outside directory")
		}
		return x.readAt(base+int64(off), n)
	}
	// find returns the offset field of the entry with the given id, or of
	// the first entry when first is set.
	find := func(off uint32, id uint32, first bool) (uint32, error) {
		t, err := rd(off, 16)
		if err != nil {
			return 0, err
		}
		named := int(binary.LittleEndian.Uint16(t[12:]))
		ids := int(binary.LittleEndian.Uint16(t[14:]))
		if named+ids > 4096 {
			return 0, errors.New("resource directory too large")
		}
		if first {
			if named+ids == 0 {
				return 0, errors.New("empty resource directory")
			}
			e, err := rd(off+16, 8)
			if err != nil {
				return 0, err
			}
			return innoU32(e[4:]), nil
		}
		for i := named; i < named+ids; i++ {
			e, err := rd(off+16+uint32(i)*8, 8)
			if err != nil {
				return 0, err
			}
			if innoU32(e) == id {
				return innoU32(e[4:]), nil
			}
		}
		return 0, errors.New("no Inno loader resource")
	}
	o1, err := find(0, 10, false)
	if err != nil || o1&0x80000000 == 0 {
		return nil, errors.New("no Inno loader resource")
	}
	o2, err := find(o1&0x7fffffff, 11111, false)
	if err != nil || o2&0x80000000 == 0 {
		return nil, errors.New("no Inno loader resource")
	}
	o3, err := find(o2&0x7fffffff, 0, true)
	if err != nil || o3&0x80000000 != 0 {
		return nil, errors.New("no Inno loader resource")
	}
	de, err := rd(o3, 8)
	if err != nil {
		return nil, err
	}
	dataRVA, dsz := innoU32(de), innoU32(de[4:])
	if dsz < 44 || dsz > innoMaxRes {
		return nil, errors.New("bad loader resource size")
	}
	fo, ok := toFile(dataRVA)
	if !ok {
		return nil, errors.New("loader resource outside sections")
	}
	return x.readAt(fo, int(dsz))
}

// ---- blocks ----

func (x *Inno) readBlock(pos int64) (data []byte, next int64, err error) {
	h, err := x.readAt(pos, 9)
	if err != nil {
		return nil, 0, err
	}
	if crc32.ChecksumIEEE(h[4:9]) != innoU32(h) {
		return nil, 0, errors.New("block header CRC mismatch")
	}
	stored := int64(innoU32(h[4:]))
	comp := h[8]
	if comp > 1 {
		return nil, 0, fmt.Errorf("bad block compression flag %d", comp)
	}
	pos += 9
	if stored > x.size-pos || stored > innoMaxBlock+4*(innoMaxBlock/4096+1) {
		return nil, 0, fmt.Errorf("block size %d: %w", stored, errInnoShort)
	}
	raw, err := x.readAt(pos, int(stored))
	if err != nil {
		return nil, 0, err
	}
	un := make([]byte, 0, len(raw))
	for p := 0; p < len(raw); {
		if len(raw)-p <= 4 {
			return nil, 0, errors.New("truncated block framing")
		}
		n := min(4096, len(raw)-p-4)
		d := raw[p+4 : p+4+n]
		if crc32.ChecksumIEEE(d) != innoU32(raw[p:]) {
			return nil, 0, errors.New("block data CRC mismatch")
		}
		un = append(un, d...)
		p += 4 + n
	}
	if comp == 1 {
		un, err = innoLZMA1(bytes.NewReader(un), innoMaxBlock, innoMaxBlock)
		if err != nil {
			return nil, 0, err
		}
	}
	return un, pos + stored, nil
}

// innoLZMA1 decodes an Inno LZMA1 stream: 5-byte header (properties and
// dictionary size), then a raw stream of unknown length without a
// guaranteed end marker. Output is capped at limit bytes.
func innoLZMA1(r io.Reader, limit int64, dictCap int64) ([]byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, fmt.Errorf("lzma header: %w", err)
	}
	dict := min(int64(innoU32(h[1:])), dictCap)
	dict = max(dict, 4096)
	var hdr [13]byte
	hdr[0] = h[0]
	binary.LittleEndian.PutUint32(hdr[1:], uint32(dict))
	for i := 5; i < 13; i++ {
		hdr[i] = 0xff // unknown size
	}
	lr, err := lzma.ReaderConfig{DictCap: int(dict)}.NewReader(io.MultiReader(bytes.NewReader(hdr[:]), r))
	if err != nil {
		return nil, fmt.Errorf("lzma: %w", err)
	}
	return innoReadCapped(lr, limit, true)
}

func innoLZMA2(r io.Reader, limit int64) ([]byte, error) {
	var p [1]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return nil, fmt.Errorf("lzma2 header: %w", err)
	}
	if p[0] > 40 {
		return nil, fmt.Errorf("bad lzma2 dictionary byte %d", p[0])
	}
	dict := int64(innoMaxChunk)
	if p[0] < 40 {
		dict = min(dict, int64(2|(p[0]&1))<<(p[0]/2+11))
	}
	lr, err := lzma.Reader2Config{DictCap: int(dict)}.NewReader2(r)
	if err != nil {
		return nil, fmt.Errorf("lzma2: %w", err)
	}
	return innoReadCapped(lr, limit, false)
}

// innoReadCapped reads r to EOF, failing when more than limit bytes come
// out. lenient accepts a stream that ends without its end marker.
func innoReadCapped(r io.Reader, limit int64, lenient bool) ([]byte, error) {
	lr := io.LimitReader(r, limit+1)
	b, err := io.ReadAll(lr)
	if lenient && errors.Is(err, io.ErrUnexpectedEOF) {
		// The decoder still holds decoded bytes; the next reads drain them.
		var more []byte
		more, err = io.ReadAll(lr)
		b = append(b, more...)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("decompressed data exceeds %d bytes", limit)
	}
	if err != nil && !(lenient && errors.Is(err, io.ErrUnexpectedEOF)) {
		return nil, err
	}
	return b, nil
}

// ---- parsing ----

type innoCur struct {
	b   []byte
	p   int
	err error
}

func (c *innoCur) skip(n int64) {
	if c.err != nil {
		return
	}
	if n < 0 || n > int64(len(c.b)-c.p) {
		c.err = errInnoShort
		return
	}
	c.p += int(n)
}

func (c *innoCur) take(n int) []byte {
	if c.err != nil {
		return nil
	}
	if n < 0 || n > len(c.b)-c.p {
		c.err = errInnoShort
		return nil
	}
	b := c.b[c.p : c.p+n]
	c.p += n
	return b
}

func (c *innoCur) u32() uint32 {
	b := c.take(4)
	if b == nil {
		return 0
	}
	return innoU32(b)
}

func (c *innoCur) u8() byte {
	b := c.take(1)
	if b == nil {
		return 0
	}
	return b[0]
}

func (c *innoCur) u64() uint64 {
	b := c.take(8)
	if b == nil {
		return 0
	}
	return binary.LittleEndian.Uint64(b)
}

// str reads a length-prefixed string.
func (c *innoCur) str() []byte {
	n := c.u32()
	if c.err != nil {
		return nil
	}
	if int64(n) > int64(len(c.b)-c.p) {
		c.err = errInnoShort
		return nil
	}
	return c.take(int(n))
}

func (c *innoCur) strs(n int) {
	for i := 0; i < n && c.err == nil; i++ {
		c.str()
	}
}

func (c *innoCur) count() int {
	n := c.u32()
	if c.err == nil && n > innoMaxList {
		c.err = fmt.Errorf("list of %d entries exceeds %d", n, innoMaxList)
	}
	return int(n)
}

func innoFlagBytes(n int) int {
	b := (n + 7) / 8
	if b == 3 {
		b = 4
	}
	return b
}

// innoOptionFlags lists the header option flags stored for v, in order.
func innoOptionFlags(v innoVer) []string {
	var f []string
	add := func(cond bool, names ...string) {
		if cond {
			f = append(f, names...)
		}
	}
	add(true, "DisableStartupPrompt")
	add(v.lt(5, 3, 10), "Uninstallable")
	add(true, "CreateAppDir")
	add(v.lt(5, 3, 3), "DisableDirPage", "DisableProgramGroupPage")
	add(true, "AllowNoIcons", "AlwaysRestart", "AlwaysUsePersonalGroup")
	add(!v.geExt(6, 4, 0, 1), "WindowVisible", "WindowShowCaption", "WindowResizable", "WindowStartMaximized")
	add(true, "EnableDirDoesntExistWarning", "Password", "AllowRootDirectory", "DisableFinishedPage")
	add(v.lt(5, 6, 1), "ChangesAssociations")
	add(v.lt(5, 3, 8), "CreateUninstallRegKey")
	add(true, "UsePreviousAppDir")
	add(!v.geExt(6, 4, 0, 1), "BackColorHorizontal")
	add(true, "UsePreviousGroup", "UpdateUninstallLogAppName", "UsePreviousSetupType",
		"DisableReadyMemo", "AlwaysShowComponentsList", "FlatComponentsList", "ShowComponentSizes",
		"UsePreviousTasks", "DisableReadyPage", "AlwaysShowDirOnReadyPage", "AlwaysShowGroupOnReadyPage",
		"AllowUNCPath", "UserInfoPage", "UsePreviousUserInfo", "UninstallRestartComputer",
		"RestartIfNeededByRun", "ShowTasksTreeLines", "AllowCancelDuringInstall", "WizardImageStretch",
		"AppendDefaultDirName", "AppendDefaultGroupName", "EncryptionUsed")
	add(v.lt(5, 6, 1), "ChangesEnvironment")
	add(!v.unicode, "ShowUndisplayableLanguages")
	add(true, "SetupLogging", "SignedUninstaller")
	add(v.ge(5, 3, 8), "UsePreviousLanguage")
	add(v.ge(5, 3, 9), "DisableWelcomePage")
	add(v.ge(5, 5, 0), "CloseApplications", "RestartApplications", "AllowNetworkDrive")
	add(v.ge(5, 5, 7), "ForceCloseApplications")
	add(v.ge(6, 0, 0), "AppNameHasConsts", "UsePreviousPrivileges", "WizardResizable")
	add(v.ge(6, 3, 0), "UninstallLogging")
	return f
}

func innoDataFlags(v innoVer) []string {
	f := []string{"VersionInfoValid", "VersionInfoNotValid", "TimeStampInUTC", "IsUninstallerExe",
		"CallInstructionOptimized", "Touch", "ChunkEncrypted", "ChunkCompressed"}
	if v.ge(5, 1, 13) {
		f = append(f, "SolidBreak")
	}
	if v.ge(5, 5, 7) && v.lt(6, 3, 0) {
		f = append(f, "Sign", "SignOnce")
	}
	return f
}

type innoParsed struct {
	comp  byte
	spd   uint32
	files []innoFile // name unset until adopt
	raw   []string   // decoded destinations, parallel to files
	data  []innoData
	enc   bool
}

func innoIndex(names []string, n string) int {
	for i, s := range names {
		if s == n {
			return i
		}
	}
	return -1
}

func (x *Inno) tryParse(blk1, blk2 []byte, v innoVer) (*innoParsed, error) {
	c := &innoCur{b: blk1}
	res := &innoParsed{}

	// strings
	n := 12
	if v.ge(5, 1, 13) {
		n++
	}
	c.strs(n)
	if v.lt(5, 2, 5) {
		c.strs(3)
	}
	c.strs(7)
	if v.lt(5, 2, 5) {
		c.str() // compiled code
	}
	c.strs(4)
	if v.ge(5, 3, 8) {
		c.str()
	}
	if v.ge(5, 3, 10) {
		c.str()
	}
	if v.ge(5, 5, 0) {
		c.str()
	}
	if v.ge(5, 5, 6) {
		c.str()
	}
	if v.ge(5, 6, 1) {
		c.strs(2)
	}
	if v.ge(6, 3, 0) {
		c.strs(2)
	}
	if v.ge(5, 2, 5) {
		c.strs(3)
	}
	if v.ge(5, 2, 1) && v.lt(5, 3, 10) {
		c.str()
	}
	if v.ge(5, 2, 5) {
		c.str() // compiled code
	}
	if !v.unicode {
		c.skip(32) // lead bytes
	}

	// counts
	nLang, nMsg, nPerm := c.count(), c.count(), c.count()
	nType, nComp, nTask := c.count(), c.count(), c.count()
	nDir, nFile, nData := c.count(), c.count(), c.count()
	for i := 0; i < 7; i++ { // icon, ini, registry, delete, uninstall delete, run, uninstall run
		c.count()
	}
	if c.err != nil {
		return nil, c.err
	}

	c.skip(20) // windows version range
	cols := 0
	if !v.geExt(6, 4, 0, 1) {
		cols = 2
	}
	if v.lt(5, 5, 7) {
		cols++
	}
	c.skip(int64(cols) * 4)
	if v.ge(6, 0, 0) {
		c.skip(9)
	}
	if v.ge(5, 5, 7) {
		c.skip(1)
	}
	switch {
	case v.ge(6, 4, 0):
		c.skip(4 + 44)
	case v.ge(5, 3, 9):
		c.skip(20 + 8)
	default:
		c.skip(16 + 8)
	}
	c.skip(8) // extra disk space
	res.spd = c.u32()
	c.skip(2) // uninstall log mode, dir exists warning
	c.skip(1) // privileges
	if v.ge(5, 7, 0) {
		c.skip(1)
	}
	c.skip(2) // show language dialog, language detection
	res.comp = c.u8()
	if v.lt(6, 3, 0) {
		c.skip(2) // architecture flag sets
	}
	if v.ge(5, 2, 1) && v.lt(5, 3, 10) {
		c.skip(8)
	}
	if v.ge(5, 3, 3) {
		c.skip(2)
	}
	switch {
	case v.ge(5, 5, 0):
		c.skip(8)
	case v.ge(5, 3, 6):
		c.skip(4)
	}
	if v.is(5, 3, 10, 1) || v.is(5, 4, 2, 1) || v.is(5, 5, 0, 1) {
		c.skip(1)
	}
	opts := innoOptionFlags(v)
	fb := c.take(innoFlagBytes(len(opts)))
	if c.err != nil {
		return nil, c.err
	}
	if i := innoIndex(opts, "EncryptionUsed"); i >= 0 && fb[i/8]&(1<<(i%8)) != 0 {
		res.enc = true
	}
	maxComp := byte(3)
	if v.ge(5, 3, 9) {
		maxComp = 4
	}
	if res.comp > maxComp {
		return nil, fmt.Errorf("bad compression kind %d", res.comp)
	}
	if res.spd == 0 || res.spd > 1<<20 {
		return nil, errors.New("bad slices per disk")
	}

	// lists
	skipCond := func() { c.strs(6) }
	for i := 0; i < nLang && c.err == nil; i++ {
		c.strs(2) // name, language name
		if v.is(5, 5, 7, 1) {
			c.str()
		}
		c.strs(4) // fonts
		c.str()   // data
		c.strs(3) // license, info before, info after
		c.skip(4) // id
		if !v.unicode || v.lt(5, 3, 0) {
			c.skip(4) // codepage (ANSI) or ignored word (Unicode before 5.3.0)
		}
		c.skip(16) // font sizes
		if v.is(5, 5, 7, 1) {
			c.skip(4)
		}
		if v.ge(5, 2, 3) {
			c.skip(1)
		}
	}
	for i := 0; i < nMsg && c.err == nil; i++ {
		c.strs(2)
		c.skip(4)
	}
	c.strs(nPerm)
	for i := 0; i < nType && c.err == nil; i++ {
		c.strs(4)
		c.skip(20)
		c.skip(1 + 1 + 8)
	}
	for i := 0; i < nComp && c.err == nil; i++ {
		c.strs(5)
		c.skip(8 + 4 + 1) // extra disk space, level, used
		c.skip(20)
		c.skip(1 + 8)
	}
	for i := 0; i < nTask && c.err == nil; i++ {
		c.strs(6)
		c.skip(4 + 1) // level, used
		c.skip(20)
		c.skip(1)
	}
	for i := 0; i < nDir && c.err == nil; i++ {
		c.str()
		skipCond()
		c.skip(4)
		c.skip(20)
		c.skip(2)
		c.skip(1)
	}
	res.files = make([]innoFile, 0, min(nFile, 4096))
	res.raw = make([]string, 0, min(nFile, 4096))
	for i := 0; i < nFile && c.err == nil; i++ {
		c.str() // source
		dest := c.str()
		c.str() // font
		if v.ge(5, 2, 5) {
			c.str()
		}
		skipCond()
		c.skip(20)
		loc := c.u32()
		c.skip(4 + 8 + 2 + 4)
		typ := c.u8()
		if c.err != nil {
			break
		}
		if typ > 1 {
			return nil, fmt.Errorf("bad file entry type %d", typ)
		}
		if typ == 1 {
			continue // uninstaller
		}
		name, err := innoDecodeName(dest, v.unicode)
		if err != nil {
			return nil, err
		}
		res.files = append(res.files, innoFile{loc: int(min(loc, 1<<30))})
		res.raw = append(res.raw, name)
	}
	if c.err != nil {
		return nil, fmt.Errorf("header lists: %w", c.err)
	}

	// data entries
	d := &innoCur{b: blk2}
	dflags := innoDataFlags(v)
	res.data = make([]innoData, 0, min(nData, 4096))
	for i := 0; i < nData; i++ {
		var e innoData
		e.first, e.last, e.chunkOff = d.u32(), d.u32(), d.u32()
		e.fileOff, e.fileSize, e.chunkSize = d.u64(), d.u64(), d.u64()
		switch {
		case v.ge(6, 4, 0):
			e.sum = append([]byte{3}, d.take(32)...)
		case v.ge(5, 3, 9):
			e.sum = append([]byte{2}, d.take(20)...)
		default:
			e.sum = append([]byte{1}, d.take(16)...)
		}
		d.skip(8 + 4 + 4)
		fl := d.take(innoFlagBytes(len(dflags)))
		if v.ge(6, 3, 0) {
			d.skip(1)
		}
		if d.err != nil {
			return nil, fmt.Errorf("data entries: %w", d.err)
		}
		bit := func(name string) bool {
			k := innoIndex(dflags, name)
			return k >= 0 && fl[k/8]&(1<<(k%8)) != 0
		}
		e.compressed = bit("ChunkCompressed")
		e.filter = bit("CallInstructionOptimized")
		e.encrypted = bit("ChunkEncrypted")
		if e.first > e.last || e.last-e.first > innoMaxList {
			return nil, errors.New("bad slice range in data entry")
		}
		res.data = append(res.data, e)
	}
	return res, nil
}

// innoDecodeName converts a stored string: UTF-16LE (Unicode builds) or
// cp1252.
func innoDecodeName(b []byte, unicode bool) (string, error) {
	if unicode {
		if len(b)%2 != 0 {
			return "", errors.New("odd length UTF-16 string")
		}
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(b[2*i:])
		}
		return string(utf16.Decode(u)), nil
	}
	var sb strings.Builder
	for _, ch := range b {
		if ch >= 0x80 && ch < 0xa0 {
			sb.WriteRune(innoCP1252[ch-0x80])
		} else {
			sb.WriteRune(rune(ch))
		}
	}
	return sb.String(), nil
}

var innoCP1252 = [32]rune{
	0x20AC, 0x81, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
	0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x8D, 0x017D, 0x8F,
	0x90, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
	0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x9D, 0x017E, 0x0178,
}

// innoMapName turns a destination such as `{app}\bin\a.dll` into a
// relative slash path. It returns "" for an empty result.
func innoMapName(dest string) string {
	s := dest
	var segs []string
	if strings.HasPrefix(s, "{") && !strings.HasPrefix(s, "{{") {
		if end := innoConstEnd(s); end > 0 {
			c := s[1:end]
			if i := strings.IndexAny(c, ":|"); i >= 0 {
				c = c[:i]
			}
			c = innoConstName(c)
			if c != "app" {
				if c == "" {
					c = "const"
				}
				segs = append(segs, c)
			}
			s = s[end+1:]
		}
	}
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '{' {
			if i+1 < len(s) && s[i+1] == '{' {
				sb.WriteByte('{')
				i++
				continue
			}
			if end := innoConstEnd(s[i:]); end > 0 {
				c := s[i+1 : i+end]
				if j := strings.IndexAny(c, ":|"); j >= 0 {
					c = c[:j]
				}
				sb.WriteString(innoConstName(c))
				i += end
				continue
			}
		}
		sb.WriteByte(s[i])
	}
	for _, seg := range strings.FieldsFunc(sb.String(), func(r rune) bool { return r == '/' || r == '\\' }) {
		switch seg {
		case ".":
		case "..":
			if len(segs) > 0 {
				segs = segs[:len(segs)-1]
			}
		default:
			segs = append(segs, seg)
		}
	}
	for i, seg := range segs {
		segs[i] = strings.Map(func(r rune) rune {
			if r < 32 || strings.ContainsRune(`<>:"|?*`, r) {
				return '$'
			}
			return r
		}, seg)
	}
	return strings.Join(segs, "/")
}

func innoConstEnd(s string) int {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func innoConstName(c string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 32
		}
		return -1
	}, c)
}

// adopt installs a parse result.
func (x *Inno) adopt(p *innoParsed) error {
	if p.enc {
		return fmt.Errorf("%w: encrypted installer", ErrUnsupported)
	}
	x.comp, x.spd, x.data = p.comp, p.spd, p.data
	for _, d := range p.data {
		if d.encrypted {
			return fmt.Errorf("%w: encrypted data", ErrUnsupported)
		}
		if d.compressed && x.comp == 2 {
			return fmt.Errorf("%w: bzip2 compression", ErrUnsupported)
		}
	}
	x.byName = map[string]int{}
	for i, f := range p.files {
		if f.loc >= len(p.data) {
			continue // external file
		}
		name := innoMapName(p.raw[i])
		if name == "" {
			continue
		}
		key := fold(name)
		if _, dup := x.byName[key]; dup {
			for n := 1; ; n++ {
				cand := fmt.Sprintf("%s#%d", name, n)
				if _, ok := x.byName[fold(cand)]; !ok {
					name, key = cand, fold(cand)
					break
				}
			}
		}
		x.byName[key] = len(x.files)
		x.files = append(x.files, innoFile{name: name, loc: f.loc})
		x.entries = append(x.entries, Entry{Name: name, Size: int64(min(p.data[f.loc].fileSize, 1<<62))})
	}
	sort.Slice(x.entries, func(i, j int) bool { return x.entries[i].Name < x.entries[j].Name })
	return nil
}

// ---- Extractor ----

// List returns the files in sorted order.
func (x *Inno) List() ([]Entry, error) {
	return append([]Entry(nil), x.entries...), nil
}

// Open returns the named file (ASCII case-insensitive), checksum verified.
func (x *Inno) Open(name string) (io.ReadCloser, error) {
	key := fold(strings.TrimLeft(strings.ReplaceAll(name, "\\", "/"), "/"))
	i, ok := x.byName[key]
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	d := &x.data[x.files[i].loc]
	b, err := x.fileBytes(d)
	if err != nil {
		return nil, fmt.Errorf("inno: %s: %w", x.files[i].name, err)
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

func (x *Inno) fileBytes(d *innoData) ([]byte, error) {
	if d.fileSize > innoMaxChunk {
		return nil, fmt.Errorf("file size %d exceeds cap", d.fileSize)
	}
	chunk, err := x.chunk(d)
	if err != nil {
		return nil, err
	}
	if d.fileOff > uint64(len(chunk)) || d.fileSize > uint64(len(chunk))-d.fileOff {
		return nil, errors.New("file lies outside its chunk")
	}
	b := append([]byte(nil), chunk[d.fileOff:d.fileOff+d.fileSize]...)
	if d.filter {
		switch {
		case x.ver.lt(5, 2, 0):
			innoUnfilter4108(b)
		case x.ver.lt(5, 3, 9):
			innoUnfilter5200(b, false)
		default:
			innoUnfilter5200(b, true)
		}
	}
	// The checksum covers the file after the call filter is undone.
	var h hash.Hash
	switch d.sum[0] {
	case 3:
		h = sha256.New()
	case 2:
		h = sha1.New()
	default:
		h = md5.New()
	}
	h.Write(b)
	if !bytes.Equal(h.Sum(nil), d.sum[1:]) {
		return nil, errors.New("checksum mismatch")
	}
	return b, nil
}

// sliceInfo resolves slice i to a file and its usable range.
func (x *Inno) sliceInfo(i uint32) (innoSlice, error) {
	if s, ok := x.slices[i]; ok {
		return s, nil
	}
	if x.dataOff != 0 {
		if i != 0 {
			return innoSlice{}, fmt.Errorf("embedded data has no slice %d", i)
		}
		s := innoSlice{name: x.archive, base: x.dataOff, end: x.size - x.dataOff}
		x.slices[i] = s
		return s, nil
	}
	spd := x.spd
	var fname string
	if spd <= 1 {
		fname = fmt.Sprintf("%s-%d.bin", x.stem, i+1)
	} else {
		if spd > 26 {
			return innoSlice{}, fmt.Errorf("bad slices per disk %d", spd)
		}
		fname = fmt.Sprintf("%s-%d%c.bin", x.stem, i/spd+1, 'a'+rune(i%spd))
	}
	ents, err := fs.ReadDir(x.fsys, x.dir)
	if err != nil {
		return innoSlice{}, err
	}
	actual := ""
	for _, e := range ents {
		if !e.IsDir() && fold(e.Name()) == fold(fname) {
			actual = path.Join(x.dir, e.Name())
			break
		}
	}
	if actual == "" {
		return innoSlice{}, fmt.Errorf("slice file %s: %w", fname, fs.ErrNotExist)
	}
	st, err := fs.Stat(x.fsys, actual)
	if err != nil {
		return innoSlice{}, err
	}
	rc, err := innoSection(x.fsys, actual, 0, 12)
	if err != nil {
		return innoSlice{}, err
	}
	var h [12]byte
	_, err = io.ReadFull(rc, h[:])
	rc.Close()
	if err != nil {
		return innoSlice{}, fmt.Errorf("slice file %s: %w", fname, err)
	}
	if string(h[:8]) != innoSliceMagics[0] && string(h[:8]) != innoSliceMagics[1] {
		return innoSlice{}, fmt.Errorf("slice file %s: bad magic", fname)
	}
	sz := int64(innoU32(h[8:]))
	if sz < 12 || sz > st.Size() {
		return innoSlice{}, fmt.Errorf("slice file %s: bad slice size %d", fname, sz)
	}
	s := innoSlice{name: actual, end: sz}
	x.slices[i] = s
	return s, nil
}

// innoChain reads a chunk, continuing into the next slice when it spans.
type innoChain struct {
	x      *Inno
	slice  uint32
	last   uint32
	pos    int64
	remain int64
	cur    io.ReadCloser
	left   int64
}

func (c *innoChain) Read(p []byte) (int, error) {
	for {
		if c.remain <= 0 {
			return 0, io.EOF
		}
		if c.cur == nil {
			if c.slice > c.last {
				return 0, errors.New("chunk runs past its last slice")
			}
			s, err := c.x.sliceInfo(c.slice)
			if err != nil {
				return 0, err
			}
			avail := s.end - c.pos
			if avail <= 0 {
				return 0, fmt.Errorf("chunk range outside slice %d", c.slice)
			}
			n := min(avail, c.remain)
			if c.cur, err = innoSection(c.x.fsys, s.name, s.base+c.pos, n); err != nil {
				return 0, err
			}
			c.left = n
		}
		n, err := c.cur.Read(p)
		c.remain -= int64(n)
		c.left -= int64(n)
		if n > 0 {
			return n, nil
		}
		if err == io.EOF {
			c.cur.Close()
			c.cur = nil
			if c.left > 0 {
				return 0, io.ErrUnexpectedEOF
			}
			c.slice++
			c.pos = 12
			continue
		}
		if err != nil {
			return 0, err
		}
	}
}

func (c *innoChain) Close() error {
	if c.cur != nil {
		return c.cur.Close()
	}
	return nil
}

// chunk returns the decompressed chunk of d, decoding it once.
func (x *Inno) chunk(d *innoData) ([]byte, error) {
	key := innoChunk{d.first, d.last, d.chunkOff, d.chunkSize, d.compressed}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.cbuf != nil && x.ckey == key {
		return x.cbuf, nil
	}
	if d.chunkSize > innoMaxChunk+(1<<20) {
		return nil, fmt.Errorf("chunk size %d exceeds cap", d.chunkSize)
	}
	ch := &innoChain{x: x, slice: d.first, last: d.last, pos: int64(d.chunkOff), remain: int64(d.chunkSize) + 4}
	defer ch.Close()
	var magic [4]byte
	if _, err := io.ReadFull(ch, magic[:]); err != nil {
		return nil, fmt.Errorf("chunk: %w", err)
	}
	if string(magic[:]) != innoChunkMagic {
		return nil, errors.New("bad chunk magic")
	}
	var out []byte
	var err error
	switch {
	case !d.compressed || x.comp == 0:
		out, err = innoReadCapped(ch, innoMaxChunk, false)
		if err == nil && uint64(len(out)) != d.chunkSize {
			err = io.ErrUnexpectedEOF
		}
	case x.comp == 1:
		var zr io.ReadCloser
		if zr, err = zlib.NewReader(ch); err == nil {
			out, err = innoReadCapped(zr, innoMaxChunk, false)
			zr.Close()
		}
	case x.comp == 3:
		out, err = innoLZMA1(ch, innoMaxChunk, innoMaxChunk)
	case x.comp == 4:
		out, err = innoLZMA2(ch, innoMaxChunk)
	default:
		err = fmt.Errorf("%w: compression kind %d", ErrUnsupported, x.comp)
	}
	if err != nil {
		return nil, fmt.Errorf("chunk: %w", err)
	}
	x.ckey, x.cbuf = key, out
	return out, nil
}

// ---- x86 call filters ----

// innoUnfilter4108 undoes the filter of Inno Setup before 5.2.0.
func innoUnfilter4108(b []byte) {
	var addr uint32
	left := 0
	off := uint32(5)
	for i := range b {
		if left == 0 {
			if b[i] == 0xe8 || b[i] == 0xe9 {
				addr = ^off + 1
				left = 4
			}
		} else {
			addr += uint32(b[i])
			b[i] = byte(addr)
			addr >>= 8
			left--
		}
		off++
	}
}

// innoUnfilter5200 undoes the filter of Inno Setup 5.2.0 and later. flip
// is set for 5.3.9 and later.
func innoUnfilter5200(b []byte, flip bool) {
	var off uint32
	for i := 0; i < len(b); {
		c := b[i]
		i++
		off++
		if c != 0xe8 && c != 0xe9 {
			continue
		}
		if 0x10000-((off-1)%0x10000) < 5 {
			continue
		}
		if len(b)-i < 4 {
			return // short tail passes through unchanged
		}
		a := b[i : i+4]
		off += 4
		i += 4
		if a[3] != 0x00 && a[3] != 0xff {
			continue
		}
		rel := uint32(a[0]) | uint32(a[1])<<8 | uint32(a[2])<<16
		rel -= off & 0xffffff
		a[0], a[1], a[2] = byte(rel), byte(rel>>8), byte(rel>>16)
		if flip && rel&0x800000 != 0 {
			a[3] = ^a[3]
		}
	}
}
