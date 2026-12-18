// SPDX-License-Identifier: LGPL-2.1-or-later

// Sierra On-Line setup (SETUP.EXE + SETUP.SOL, 1996-98). The disc root
// carries SIERRA.INF, a text file whose [Files] section maps every installed
// file to a payload archive (NAME.000) or to NOARCHIVE (a plain file on the
// disc). An archive is "DISK01", a table of "DH91" records, a terminator
// record "THE_END", then each member as a PKWARE DCL stream in table order.
// A record ends with the compressed size (u32), the DOS date and the DOS
// time; the bytes before them are not needed to find the data.
//
// Only group 1 (always installed) is listed. Other groups are install
// options whose files are read from the disc at run time.

package extract

import (
	"bytes"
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
	sierraMaxRecord = 24      // longest record body between a name and the next tag
	sierraMaxFile   = 1 << 30 // output cap for one member
	sierraMaxTable  = 1 << 20 // tags searched in one archive
)

type sierraFile struct {
	name    string // below the install directory, '/' separated
	archive string // "" = loose on the disc
	size    int64
}

type sierraMember struct {
	off, comp int64
}

// Sierra reads a SIERRA.INF file set.
type Sierra struct {
	fsys   fs.FS
	loose  *Loose // disc directory holding SIERRA.INF
	files  []sierraFile
	byName map[string]int
	tables map[string]map[string]sierraMember // folded archive -> folded member -> place
}

// NewSierra opens the SIERRA.INF named by archive.
func NewSierra(fsys fs.FS, archive string) (*Sierra, error) {
	dir := path.Dir(strings.Trim(archive, "/"))
	l, err := NewLoose(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("sierra: %w", err)
	}
	rc, err := l.Open(path.Base(archive))
	if err != nil {
		return nil, fmt.Errorf("sierra: %w", err)
	}
	defer rc.Close()
	text, err := io.ReadAll(io.LimitReader(rc, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("sierra: %w", err)
	}
	s := &Sierra{fsys: fsys, loose: l, byName: map[string]int{}, tables: map[string]map[string]sierraMember{}}
	if err := s.parseINF(string(text)); err != nil {
		return nil, err
	}
	// The setup program copies these two from the disc root as well.
	for _, n := range []string{path.Base(archive), "LANGUAGE.INF"} {
		k := fold(n)
		if _, dup := s.byName[k]; dup {
			continue
		}
		if rc, err := l.Open(n); err == nil {
			rc.Close()
			s.byName[k] = len(s.files)
			s.files = append(s.files, sierraFile{name: n})
		}
	}
	return s, nil
}

func (s *Sierra) parseINF(text string) error {
	i := strings.Index(text, "[Files]")
	if i < 0 {
		return errors.New("sierra: no [Files] section")
	}
	for _, line := range strings.Split(text[i+len("[Files]"):], "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			break
		}
		f := strings.Split(line, ",")
		for k := range f {
			f[k] = strings.TrimSpace(f[k])
		}
		var arch string
		var size int64
		var group string
		switch {
		case len(f) == 5 && strings.EqualFold(f[1], "NOARCHIVE"):
			size, _ = strconv.ParseInt(f[3], 10, 64)
			group = f[4]
		case len(f) == 4:
			arch = f[1]
			size, _ = strconv.ParseInt(f[2], 10, 64)
			group = f[3]
		default:
			continue
		}
		if group != "1" {
			continue
		}
		name := strings.ReplaceAll(f[0], `\`, "/")
		name = strings.TrimPrefix(name, "*DESTDIR/")
		if strings.HasPrefix(name, "*") || strings.HasPrefix(name, "/") || strings.Contains(name, "..") {
			continue
		}
		k := fold(name)
		if _, dup := s.byName[k]; dup {
			continue
		}
		s.byName[k] = len(s.files)
		s.files = append(s.files, sierraFile{name: name, archive: arch, size: size})
	}
	if len(s.files) == 0 {
		return errors.New("sierra: no files in group 1")
	}
	return nil
}

// List returns the group 1 files, sorted by name.
func (s *Sierra) List() ([]Entry, error) {
	out := make([]Entry, len(s.files))
	for i, f := range s.files {
		out[i] = Entry{Name: f.name, Size: f.size}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Open returns one file.
func (s *Sierra) Open(name string) (io.ReadCloser, error) {
	i, ok := s.byName[fold(strings.Trim(name, "/"))]
	if !ok {
		return nil, fmt.Errorf("sierra: %q: %w", name, fs.ErrNotExist)
	}
	f := s.files[i]
	if f.archive == "" {
		// The disc carries loose files flat at its root as well as under
		// their install path.
		rc, err := s.loose.Open(f.name)
		if err != nil && strings.Contains(f.name, "/") {
			if rc2, err2 := s.loose.Open(path.Base(f.name)); err2 == nil {
				return rc2, nil
			}
		}
		return rc, err
	}
	data, err := s.member(f)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

func (s *Sierra) member(f sierraFile) ([]byte, error) {
	ak := fold(f.archive)
	tab, ok := s.tables[ak]
	if !ok {
		var err error
		if tab, err = s.readTable(f.archive); err != nil {
			return nil, err
		}
		s.tables[ak] = tab
	}
	// Archive members are named by their base name; the INF may add a
	// directory the table does not carry.
	m, ok := tab[fold(path.Base(f.name))]
	if !ok {
		return nil, fmt.Errorf("sierra: %q not in %s", f.name, f.archive)
	}
	rc, err := s.loose.Open(f.archive)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	in := make([]byte, m.comp)
	switch r := rc.(type) {
	case io.ReaderAt:
		var n int
		n, err = r.ReadAt(in, m.off)
		if n == len(in) {
			err = nil // ReadAt may report EOF with a full read
		}
	case io.Seeker:
		if _, err = r.Seek(m.off, io.SeekStart); err == nil {
			_, err = io.ReadFull(rc, in)
		}
	default:
		if _, err = io.CopyN(io.Discard, rc, m.off); err == nil {
			_, err = io.ReadFull(rc, in)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("sierra: %s: %w", f.name, err)
	}
	out, err := explodeDCL(in, sierraMaxFile)
	if err != nil {
		return nil, fmt.Errorf("sierra: %s: %w", f.name, err)
	}
	if f.size > 0 && int64(len(out)) != f.size {
		return nil, fmt.Errorf("sierra: %s: %d bytes, expected %d", f.name, len(out), f.size)
	}
	return out, nil
}

// readTable walks the record table of an archive and places each member.
func (s *Sierra) readTable(archive string) (map[string]sierraMember, error) {
	rc, err := s.loose.Open(archive)
	if err != nil {
		return nil, fmt.Errorf("sierra: %w", err)
	}
	defer rc.Close()
	st, err := rc.(fs.File).Stat()
	if err != nil {
		return nil, err
	}
	total := st.Size()
	// The table is small; read generously, then cut at THE_END.
	head := make([]byte, min(total, 4<<20))
	if _, err := io.ReadFull(rc, head); err != nil {
		return nil, fmt.Errorf("sierra: %s: %w", archive, err)
	}
	if !bytes.HasPrefix(head, []byte("DISK01")) {
		return nil, fmt.Errorf("sierra: %s: not a setup archive", archive)
	}
	type rec struct {
		name string
		comp int64
	}
	var recs []rec
	var sum int64
	pos := 6
	for n := 0; ; n++ {
		if n > sierraMaxTable || !bytes.HasPrefix(head[pos:], []byte("DH91")) {
			return nil, fmt.Errorf("sierra: %s: bad record table", archive)
		}
		z := bytes.IndexByte(head[pos+4:], 0)
		if z < 0 {
			return nil, fmt.Errorf("sierra: %s: bad record table", archive)
		}
		name := string(head[pos+4 : pos+4+z])
		body := pos + 4 + z + 1
		if name == "THE_END" {
			pos = body
			break
		}
		next := bytes.Index(head[body:min(len(head), body+sierraMaxRecord)], []byte("DH91"))
		if next < 9 {
			return nil, fmt.Errorf("sierra: %s: bad record for %s", archive, name)
		}
		comp := int64(binary.LittleEndian.Uint32(head[body+next-8:]))
		sum += comp
		recs = append(recs, rec{name, comp})
		pos = body + next
	}
	start := total - sum
	if start < int64(pos) {
		return nil, fmt.Errorf("sierra: %s: sizes do not fit the file", archive)
	}
	tab := make(map[string]sierraMember, len(recs))
	off := start
	for _, r := range recs {
		tab[fold(r.name)] = sierraMember{off, r.comp}
		off += r.comp
	}
	return tab, nil
}
