// SPDX-License-Identifier: LGPL-2.1-or-later

// Package install replays a manifest: it checks the files a user's own
// disc provides against the manifest, writes the output tree through a
// Writer, and produces INSTALL.REG, the INI files and the output hash. It
// never touches the host filesystem.
package install

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"io/fs"
	"sort"

	"github.com/DemiCloud/cork-install/extract"
	"github.com/DemiCloud/cork-install/manifest"
	"github.com/DemiCloud/cork-install/outhash"
	"github.com/DemiCloud/cork-install/regedit"
)

// RegFile is the output path of the registry file.
const RegFile = "INSTALL.REG"

// DefaultMaxFileSize bounds a single file (declared and actual).
const DefaultMaxFileSize = 1 << 30

// maxINIBase bounds an INI file that is edited in memory.
const maxINIBase = 16 << 20

// Writer receives the output tree. WriteFile must consume r (or return an
// error); paths are relative, validated, and use '/'.
type Writer interface {
	WriteFile(path string, r io.Reader) error
}

type Options struct {
	// Discs holds the content of each disc; Discs[0] is disc 1.
	Discs []fs.FS
	// Components names the selected components; nil selects those marked
	// default. Files without a component are always installed.
	Components []string
	// Placeholders supplies values. A placeholder with no default must be
	// supplied (an empty string counts as supplied).
	Placeholders map[string]string
	// MaxFileSize bounds each file; 0 means DefaultMaxFileSize.
	MaxFileSize int64
}

type Result struct {
	Files     []outhash.Entry // every written file, INI files and INSTALL.REG included
	Reg       []byte          // INSTALL.REG, nil when the manifest has no registry entries
	INI       []string        // output paths of the INI files
	Dirs      []string        // [[dir]] paths of selected components, sorted; the consumer creates them
	Hash      string          // sha256:<hex> over Files
	Warnings  []string
	Shortcuts []manifest.Shortcut // args expanded
	Meta      map[string]any
}

type planned struct {
	f       manifest.File
	disc    int
	cleanup bool
	ini     bool // content is rebuilt in memory (an INI edit target)
	entry   outhash.Entry
	data    []byte
}

// Replay validates m, verifies every selected file against the manifest,
// and only then writes. Problems found during validation and verification
// are all reported together.
func Replay(m *manifest.Manifest, opt Options, w Writer) (*Result, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	maxSize := opt.MaxFileSize
	if maxSize <= 0 {
		maxSize = DefaultMaxFileSize
	}
	var errs manifest.Errors
	res := &Result{Meta: m.Meta}

	vals, allDefault, err := resolvePlaceholders(m, opt.Placeholders)
	if err != nil {
		return nil, err
	}
	selected, defaultSel, err := selectComponents(m, opt.Components)
	if err != nil {
		return nil, err
	}

	// Plan files.
	cleanup := map[string]bool{}
	for _, c := range m.Cleanup {
		cleanup[manifest.Fold(c)] = true
	}
	var plan []*planned
	byTo := map[string]*planned{}
	for _, f := range m.File {
		if f.Component != "" && !selected[f.Component] {
			continue
		}
		if skipped(m, f) {
			res.Warnings = append(res.Warnings, fmt.Sprintf("skipped %s (redistributable)", f.To))
			continue
		}
		disc := f.Media
		if disc == 0 {
			disc = 1
		}
		p := &planned{f: f, disc: disc, cleanup: cleanup[manifest.Fold(f.To)]}
		plan = append(plan, p)
		byTo[manifest.Fold(f.To)] = p
	}

	// INI targets, in order of first appearance.
	type iniTarget struct {
		path string
		ops  []manifest.INI
		base *planned
	}
	iniByPath := map[string]*iniTarget{}
	var iniOrder []*iniTarget
	for _, op := range m.INI {
		k := manifest.Fold(op.File)
		t := iniByPath[k]
		if t == nil {
			t = &iniTarget{path: op.File}
			if p := byTo[k]; p != nil {
				t.path, t.base = p.f.To, p
				p.ini = true
			}
			iniByPath[k] = t
			iniOrder = append(iniOrder, t)
		}
		op.Value, err = manifest.Expand(op.Value, vals)
		if err != nil {
			return nil, err
		}
		t.ops = append(t.ops, op)
	}

	// Pass 1: verify everything before writing anything.
	exts := map[int]extract.Extractor{}
	open := func(disc int, name string) (io.ReadCloser, error) {
		ex := exts[disc]
		if ex == nil {
			if disc > len(opt.Discs) || opt.Discs[disc-1] == nil {
				return nil, fmt.Errorf("disc %d not supplied", disc)
			}
			ex, err = extract.New(m.Source.Extractor, m.Source.Archive, opt.Discs[disc-1])
			if err != nil {
				return nil, err
			}
			exts[disc] = ex
		}
		return ex.Open(name)
	}
	for _, p := range plan {
		if p.f.Size > maxSize {
			errs = append(errs, fmt.Errorf("%s: declared size %d exceeds the limit %d", p.f.From, p.f.Size, maxSize))
			continue
		}
		if p.ini && p.f.Size > maxINIBase {
			errs = append(errs, fmt.Errorf("%s: INI file too large to edit", p.f.From))
			continue
		}
		rc, err := open(p.disc, p.f.From)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p.f.From, err))
			continue
		}
		var data []byte
		p.entry, data, err = digest(rc, p.f, p.ini)
		rc.Close()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p.f.From, err))
			continue
		}
		p.data = data
	}
	if len(errs) > 0 {
		return nil, errs
	}

	// Build the output set.
	var entries []outhash.Entry
	type blob struct {
		path string
		data []byte
	}
	var blobs []blob
	seen := map[string]bool{}
	add := func(e outhash.Entry) {
		seen[manifest.Fold(e.Path)] = true
		entries = append(entries, e)
	}
	for _, p := range plan {
		if p.cleanup || p.ini {
			continue
		}
		p.entry.Path = p.f.To
		add(p.entry)
	}
	sort.SliceStable(iniOrder, func(i, j int) bool {
		return manifest.Fold(iniOrder[i].path) < manifest.Fold(iniOrder[j].path)
	})
	for _, t := range iniOrder {
		if cleanup[manifest.Fold(t.path)] {
			continue
		}
		var base []byte
		if t.base != nil {
			base = t.base.data
		}
		data := applyINI(base, t.ops)
		blobs = append(blobs, blob{t.path, data})
		res.INI = append(res.INI, t.path)
		add(outhash.FromContent(t.path, data))
	}
	if len(m.Reg) > 0 {
		regs, err := expandRegs(m.Reg, vals)
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		if err := regedit.Write(&buf, regs); err != nil {
			return nil, err
		}
		res.Reg = buf.Bytes()
		if seen[manifest.Fold(RegFile)] {
			return nil, fmt.Errorf("%s collides with a file in the output tree", RegFile)
		}
		blobs = append(blobs, blob{RegFile, res.Reg})
		add(outhash.FromContent(RegFile, res.Reg))
	}
	for k := range seen {
		if len(k) > len(RegFile) && k[:len(RegFile)+1] == "install.reg/" && len(m.Reg) > 0 {
			return nil, fmt.Errorf("%s collides with a directory in the output tree", RegFile)
		}
	}
	for _, d := range m.Dir {
		if d.Component == "" || selected[d.Component] {
			res.Dirs = append(res.Dirs, d.To)
		}
	}
	sort.Slice(res.Dirs, func(i, j int) bool { return manifest.Fold(res.Dirs[i]) < manifest.Fold(res.Dirs[j]) })
	sum, err := outhash.Sum(entries)
	if err != nil {
		return nil, err
	}
	if m.Output.Hash != "" && allDefault && defaultSel && sum != m.Output.Hash {
		return nil, fmt.Errorf("output hash %s does not match the manifest's %s", sum, m.Output.Hash)
	}

	// Pass 2: write.
	for _, p := range plan {
		if p.cleanup || p.ini {
			continue
		}
		rc, err := open(p.disc, p.f.From)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p.f.From, err)
		}
		hr := &hashReader{r: io.LimitReader(rc, p.f.Size+1), h: sha256.New()}
		err = w.WriteFile(p.f.To, hr)
		if err == nil {
			_, err = io.Copy(io.Discard, hr)
		}
		rc.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p.f.To, err)
		}
		if hr.n != p.entry.Size || !bytes.Equal(hr.h.Sum(nil), p.entry.SHA256[:]) {
			return nil, fmt.Errorf("%s: source changed during the run", p.f.From)
		}
	}
	for _, b := range blobs {
		if err := w.WriteFile(b.path, bytes.NewReader(b.data)); err != nil {
			return nil, fmt.Errorf("%s: %w", b.path, err)
		}
	}

	for _, sc := range m.Shortcut {
		sc.Args, err = manifest.Expand(sc.Args, vals)
		if err != nil {
			return nil, err
		}
		res.Shortcuts = append(res.Shortcuts, sc)
	}
	res.Files, res.Hash = entries, sum
	return res, nil
}

type hashReader struct {
	r io.Reader
	h hash.Hash
	n int64
}

func (hr *hashReader) Read(p []byte) (int, error) {
	n, err := hr.r.Read(p)
	hr.h.Write(p[:n])
	hr.n += int64(n)
	return n, err
}

// digest reads rc fully (up to the declared size plus one byte), checks
// the size and every declared hash, and returns the output entry.
func digest(rc io.Reader, f manifest.File, keep bool) (outhash.Entry, []byte, error) {
	s256 := sha256.New()
	hs := []io.Writer{s256}
	var s1 hash.Hash
	var c32 hash.Hash32
	if f.SHA1 != "" {
		s1 = sha1.New()
		hs = append(hs, s1)
	}
	if f.CRC32 != "" {
		c32 = crc32.NewIEEE()
		hs = append(hs, c32)
	}
	var buf bytes.Buffer
	if keep {
		hs = append(hs, &buf)
	}
	n, err := io.Copy(io.MultiWriter(hs...), io.LimitReader(rc, f.Size+1))
	if err != nil {
		return outhash.Entry{}, nil, err
	}
	if n != f.Size {
		return outhash.Entry{}, nil, fmt.Errorf("size is %d or more, manifest says %d", n, f.Size)
	}
	var e outhash.Entry
	e.Size = n
	copy(e.SHA256[:], s256.Sum(nil))
	if f.SHA256 != "" && hex.EncodeToString(e.SHA256[:]) != f.SHA256 {
		return e, nil, errors.New("sha256 mismatch")
	}
	if s1 != nil && hex.EncodeToString(s1.Sum(nil)) != f.SHA1 {
		return e, nil, errors.New("sha1 mismatch")
	}
	if c32 != nil && fmt.Sprintf("%08x", c32.Sum32()) != f.CRC32 {
		return e, nil, errors.New("crc32 mismatch")
	}
	return e, buf.Bytes(), nil
}

// skipped reports whether a [[skip]] entry removes f: the name equals the
// base name of f.To (ASCII-folded) and, if the entry carries hashes, f
// declares the same ones.
func skipped(m *manifest.Manifest, f manifest.File) bool {
	base := f.To
	for i := len(base) - 1; i >= 0; i-- {
		if base[i] == '/' {
			base = base[i+1:]
			break
		}
	}
	for _, s := range m.Skip {
		if manifest.Fold(s.Name) != manifest.Fold(base) {
			continue
		}
		if s.SHA1 != "" && s.SHA1 != f.SHA1 {
			continue
		}
		if s.SHA256 != "" && s.SHA256 != f.SHA256 {
			continue
		}
		return true
	}
	return false
}

func resolvePlaceholders(m *manifest.Manifest, supplied map[string]string) (vals map[string]string, allDefault bool, err error) {
	var errs manifest.Errors
	vals = map[string]string{}
	allDefault = true
	names := make([]string, 0, len(m.Placeholder))
	for n := range m.Placeholder {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		p := m.Placeholder[n]
		v, ok := supplied[n]
		if !ok {
			if p.Default == "" {
				errs = append(errs, fmt.Errorf("placeholder %q has no value", n))
				continue
			}
			v = p.Default
		}
		if len(v) > manifest.MaxString {
			errs = append(errs, fmt.Errorf("placeholder %q value is longer than %d bytes", n, manifest.MaxString))
		}
		for i := 0; i < len(v); i++ {
			if v[i] < 0x20 {
				errs = append(errs, fmt.Errorf("placeholder %q value contains a control character", n))
				break
			}
		}
		if v != p.Default {
			allDefault = false
		}
		vals[n] = v
	}
	var extra []string
	for n := range supplied {
		if _, ok := m.Placeholder[n]; !ok {
			extra = append(extra, n)
		}
	}
	sort.Strings(extra)
	for _, n := range extra {
		errs = append(errs, fmt.Errorf("unknown placeholder %q supplied", n))
	}
	if len(errs) > 0 {
		return nil, false, errs
	}
	return vals, allDefault, nil
}

func selectComponents(m *manifest.Manifest, names []string) (sel map[string]bool, isDefault bool, err error) {
	known := map[string]bool{}
	def := map[string]bool{}
	for _, c := range m.Component {
		known[c.Name] = true
		if c.Default {
			def[c.Name] = true
		}
	}
	if names == nil {
		return def, true, nil
	}
	sel = map[string]bool{}
	for _, n := range names {
		if !known[n] {
			return nil, false, fmt.Errorf("unknown component %q", n)
		}
		sel[n] = true
	}
	isDefault = len(sel) == len(def)
	for n := range sel {
		if !def[n] {
			isDefault = false
		}
	}
	return sel, isDefault, nil
}

// expandRegs returns a copy of regs with placeholders expanded in string,
// expand_string and multi_string values.
func expandRegs(regs []manifest.Reg, vals map[string]string) ([]manifest.Reg, error) {
	out := append([]manifest.Reg(nil), regs...)
	for i := range out {
		switch v := out[i].Value.(type) {
		case string:
			if out[i].Type == "binary" {
				continue
			}
			s, err := manifest.Expand(v, vals)
			if err != nil {
				return nil, err
			}
			out[i].Value = s
		case []any:
			items := make([]any, len(v))
			for j, it := range v {
				s, err := manifest.Expand(it.(string), vals)
				if err != nil {
					return nil, err
				}
				items[j] = s
			}
			out[i].Value = items
		}
	}
	return out, nil
}

// MemWriter keeps the output tree in memory.
type MemWriter struct {
	Files map[string][]byte
}

func (w *MemWriter) WriteFile(path string, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if w.Files == nil {
		w.Files = map[string][]byte{}
	}
	w.Files[path] = b
	return nil
}
