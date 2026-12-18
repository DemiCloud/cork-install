// SPDX-License-Identifier: LGPL-2.1-or-later

// Package scan inspects the files of a disc and drafts a manifest for it.
// The draft copies files only: registry, INI and shortcut operations live in
// the installer's script and are not recovered, so a draft is a starting
// point for a human or a recorder, not a finished manifest.
package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/DemiCloud/cork-install/extract"
	"github.com/DemiCloud/cork-install/manifest"
)

// Families a disc can be classified as.
const (
	FamilyInstallShield = "installshield" // ISc( cabinet set holding files
	FamilyInno          = "inno"          // Inno Setup installer
	FamilyCab           = "cab"           // MS CAB, single or a glob set
	FamilySierra        = "sierra"        // Sierra setup (SETUP.SOL, SIERRA.INF)
	FamilyLoose         = "loose"         // payload sits on the disc
	FamilyUnknown       = "unknown"       // own or DOS installer: record it
)

const maxDepth = 64

// Options tunes Scan.
type Options struct {
	// Label is the volume label, recorded in media[0] and hashed into the
	// identity. It is not visible through an fs.FS.
	Label string
	// ForceLoose drafts a loose manifest for a disc that would otherwise be
	// classified unknown (a DOS installer whose files sit on the disc).
	ForceLoose bool
}

// Result is the outcome of a scan.
type Result struct {
	Family   string
	Manifest *manifest.Manifest // nil for FamilyUnknown
	Notes    []string
}

// Identity returns the media identity of fsys (cork docs/install.md,
// "Media identity"), given the volume label.
func Identity(fsys fs.FS, label string) (string, error) {
	if strings.ContainsAny(label, "\x00\n") {
		return "", errors.New("label contains NUL or LF")
	}
	type line struct {
		p    string
		size int64
		crc  uint32
	}
	var lines []line
	seen := map[string]bool{}
	err := walk(fsys, func(p string, d fs.DirEntry) error {
		if d.IsDir() {
			return nil
		}
		fp := manifest.Fold(strings.TrimSuffix(p, "."))
		if seen[fp] {
			return fmt.Errorf("two files fold to %q: disc is unidentifiable", fp)
		}
		seen[fp] = true
		f, err := fsys.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		h := crc32.NewIEEE()
		n, err := io.Copy(h, f)
		if err != nil {
			return err
		}
		lines = append(lines, line{fp, n, h.Sum32()})
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Slice(lines, func(i, j int) bool { return lines[i].p < lines[j].p })
	h := sha256.New()
	fmt.Fprintf(h, "cork-media-v1\n%s\n", strings.TrimRight(label, " "))
	for _, l := range lines {
		fmt.Fprintf(h, "%s\x00%d\x00%08x\n", l.p, l.size, l.crc)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// walk visits every entry of fsys in lexical order, refusing deep trees.
func walk(fsys fs.FS, fn func(p string, d fs.DirEntry) error) error {
	return fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == "." {
			return nil
		}
		if strings.Count(p, "/") >= maxDepth {
			return fmt.Errorf("directory %q nested deeper than %d", p, maxDepth)
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%q is a symlink", p)
		}
		return fn(p, d)
	})
}

type cabCand struct {
	p     string // path on disc
	isc   bool
	mscab bool
}

// findInno lists setup.exe / install.exe candidates within two levels,
// shallowest first.
func findInno(fsys fs.FS) ([]string, error) {
	var out []string
	err := walk(fsys, func(p string, d fs.DirEntry) error {
		if d.IsDir() || strings.Count(p, "/") > 2 || redistPath(p) {
			return nil
		}
		switch manifest.Fold(path.Base(p)) {
		case "setup.exe", "install.exe":
			out = append(out, p)
		}
		return nil
	})
	sort.SliceStable(out, func(i, j int) bool {
		di, dj := strings.Count(out[i], "/"), strings.Count(out[j], "/")
		if di != dj {
			return di < dj
		}
		return out[i] < out[j]
	})
	return out, err
}

// findCabs lists *.cab files within three directory levels, by magic.
func findCabs(fsys fs.FS) ([]cabCand, error) {
	var out []cabCand
	err := walk(fsys, func(p string, d fs.DirEntry) error {
		if d.IsDir() || strings.Count(p, "/") > 2 || !strings.HasSuffix(manifest.Fold(p), ".cab") {
			return nil
		}
		f, err := fsys.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		var m [4]byte
		if _, err := io.ReadFull(f, m[:]); err != nil {
			return nil
		}
		switch string(m[:]) {
		case "ISc(":
			out = append(out, cabCand{p: p, isc: true})
		case "MSCF":
			out = append(out, cabCand{p: p, mscab: true})
		}
		return nil
	})
	return out, err
}

// redistDirs hold redistributables or installer files, never game payload.
var redistDirs = map[string]bool{"directx": true, "redist": true, "dxsetup": true, "dx": true}

func redistPath(p string) bool {
	for _, part := range strings.Split(manifest.Fold(p), "/") {
		if redistDirs[part] {
			return true
		}
	}
	return false
}

// globFor returns "dir/Stem?.cab" when every cabinet in names shares stem and
// length and differs by digits; otherwise "".
func globFor(names []string) string {
	if len(names) < 2 {
		return ""
	}
	base := path.Base(names[0])
	pat := []byte(base)
	for _, n := range names[1:] {
		b := path.Base(n)
		if len(b) != len(base) {
			return ""
		}
		for i := range b {
			if b[i] != base[i] {
				if b[i] < '0' || b[i] > '9' || base[i] < '0' || base[i] > '9' {
					return ""
				}
				pat[i] = '?'
			}
		}
	}
	if dir := path.Dir(names[0]); dir != "." {
		return dir + "/" + string(pat)
	}
	return string(pat)
}

// Scan classifies fsys and drafts a manifest.
func Scan(fsys fs.FS, opt Options) (*Result, error) {
	res, err := scanDisc(fsys, opt)
	if err != nil {
		return nil, err
	}
	if kinds, derr := DetectInstaller(fsys); derr == nil && len(kinds) > 0 {
		names := make([]string, len(kinds))
		for i, k := range kinds {
			names[i] = string(k)
		}
		res.Notes = append(res.Notes, "installer signatures: "+strings.Join(names, ", "))
	}
	return res, nil
}

func scanDisc(fsys fs.FS, opt Options) (*Result, error) {
	id, err := Identity(fsys, opt.Label)
	if err != nil {
		return nil, err
	}
	res := &Result{Family: FamilyUnknown}
	seen := map[string]string{}
	m := &manifest.Manifest{
		SchemaVersion: 1,
		Media:         []manifest.Media{{Disc: 1, Label: opt.Label, Identity: id}},
		Meta:          map[string]any{"draft": true},
	}

	cabs, err := findCabs(fsys)
	if err != nil {
		return nil, err
	}
	var (
		ex      extract.Extractor
		entries []extract.Entry
		hasIS3  bool
	)
	// Group cabinets by directory, shallowest first.
	byDir := map[string][]cabCand{}
	var dirs []string
	for _, c := range cabs {
		// _sys1.cab and _user1.cab are installer-internal.
		if redistPath(c.p) || strings.HasPrefix(path.Base(c.p), "_") {
			continue
		}
		d := path.Dir(c.p)
		if _, ok := byDir[d]; !ok {
			dirs = append(dirs, d)
		}
		byDir[d] = append(byDir[d], c)
	}
	sort.SliceStable(dirs, func(i, j int) bool {
		di, dj := strings.Count(dirs[i], "/"), strings.Count(dirs[j], "/")
		if di != dj {
			return di < dj
		}
		return dirs[i] < dirs[j]
	})
	for _, d := range dirs {
		var isc, ms []string
		for _, c := range byDir[d] {
			if c.isc {
				isc = append(isc, c.p)
			} else {
				ms = append(ms, c.p)
			}
		}
		sort.Strings(isc)
		sort.Strings(ms)
		for _, p := range isc {
			e, err := extract.New("installshield", p, fsys)
			if err != nil {
				res.Notes = append(res.Notes, fmt.Sprintf("%s: %v", p, err))
				continue
			}
			l, err := e.List()
			if err != nil || len(l) == 0 {
				if err == nil {
					hasIS3 = true
					res.Notes = append(res.Notes, fmt.Sprintf("%s: InstallShield header with no files (payload is outside the cabinet)", p))
				}
				continue
			}
			ex, entries, m.Source = e, l, manifest.Source{Extractor: "installshield", Archive: p}
			res.Family = FamilyInstallShield
			break
		}
		if ex == nil && len(ms) > 0 {
			arch := globFor(ms)
			if arch == "" {
				arch = ms[0]
				if len(ms) > 1 {
					res.Notes = append(res.Notes, fmt.Sprintf("%s: %d unrelated cabinets, using %s only", d, len(ms), arch))
				}
			}
			e, err := extract.New("cab", arch, fsys)
			if err != nil {
				res.Notes = append(res.Notes, fmt.Sprintf("%s: %v", arch, err))
			} else if l, err := e.List(); err == nil && len(l) > 0 {
				ex, entries, m.Source = e, l, manifest.Source{Extractor: "cab", Archive: arch}
				res.Family = FamilyCab
			}
		}
		if ex != nil {
			break
		}
	}

	if ex == nil {
		if kinds, derr := DetectInstaller(fsys); derr == nil && slices.Contains(kinds, KindInno) {
			cands, _ := findInno(fsys)
			for _, p := range cands {
				e, err := extract.New("inno", p, fsys)
				if err != nil {
					res.Notes = append(res.Notes, fmt.Sprintf("%s: %v (Inno Setup payload not extracted, record the install)", p, err))
					continue
				}
				if l, err := e.List(); err == nil && len(l) > 0 {
					ex, entries, m.Source = e, l, manifest.Source{Extractor: "inno", Archive: p}
					res.Family = FamilyInno
					break
				}
			}
		}
	}

	var splan *sierraPlan
	if ex == nil {
		if inf := findSierraINF(fsys); inf != "" {
			if sp, err := planSierra(fsys, inf); err != nil {
				res.Notes = append(res.Notes, fmt.Sprintf("%s: %v", inf, err))
			} else if e, err := extract.New("sierra", inf, fsys); err != nil {
				res.Notes = append(res.Notes, fmt.Sprintf("%s: %v", inf, err))
			} else if l, err := e.List(); err == nil && len(l) > 0 {
				ex, entries, splan = e, l, sp
				m.Source = manifest.Source{Extractor: "sierra", Archive: inf}
				res.Family = FamilySierra
			}
		}
	}

	var plan *msiPlan
	if splan != nil {
		for _, e := range entries {
			addFile(seen, m, res, ex, e.Name, splan.dir+"/"+e.Name)
		}
		// The setup program also copies these from the disc root.
		if le, err := extract.NewLoose(fsys, path.Dir(m.Source.Archive)); err == nil {
			for _, n := range []string{"SIERRA.INF", "LANGUAGE.INF"} {
				if _, err := le.Open(n); err == nil {
					addFile(seen, m, res, le, n, splan.dir+"/"+n)
				}
			}
		}
		m.Reg, m.INI = splan.reg, splan.ini
		res.Notes = append(res.Notes, splan.notes...)
		if splan.title != "" {
			m.Meta["title"] = splan.title
		}
	} else if ex != nil {
		if res.Family == FamilyCab {
			plan = findMSIPlan(fsys, res)
		}
		if plan != nil {
			unmapped := 0
			for _, e := range entries {
				rel, ok := plan.files[manifest.Fold(e.Name)]
				if !ok {
					unmapped++
					continue
				}
				addFile(seen, m, res, ex, e.Name, rel)
			}
			if unmapped > 0 {
				res.Notes = append(res.Notes, fmt.Sprintf("msi: %d cabinet entries have no File row or install outside INSTALLDIR, left out", unmapped))
			}
			m.Reg, m.INI, m.Shortcut = plan.reg, plan.ini, plan.shortcuts
			res.Notes = append(res.Notes, plan.notes...)
			if plan.product != "" {
				m.Meta["title"] = plan.product
			}
		} else {
			res.Notes = append(res.Notes, "files go to game/<name inside the archive>; the real directory mapping lives in the installer script")
			for _, e := range entries {
				addFile(seen, m, res, ex, e.Name, e.Name)
			}
		}
	} else {
		var markers []string
		var skipDirs []string
		isInstDir := map[string]bool{}
		err := walk(fsys, func(p string, d fs.DirEntry) error {
			if d.IsDir() {
				return nil
			}
			switch manifest.Fold(path.Base(p)) {
			case "setup.ins", "_inst32i.ex_":
				hasIS3 = true
				isInstDir[path.Dir(p)] = true
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		if !hasIS3 && !opt.ForceLoose {
			res.Notes = append(res.Notes, "no cabinet payload and no InstallShield script: own or DOS installer, record it or rescan with ForceLoose")
			return res, nil
		}
		le, err := extract.NewLoose(fsys, ".")
		if err != nil {
			return nil, err
		}
		err = walk(fsys, func(p string, d fs.DirEntry) error {
			if d.IsDir() {
				if redistPath(p) || isInstDir[p] {
					skipDirs = append(skipDirs, p)
					return fs.SkipDir
				}
				return nil
			}
			if installerFile(path.Base(p)) {
				markers = append(markers, p)
				return nil
			}
			addFile(seen, m, res, le, p, p)
			return nil
		})
		if err != nil {
			return nil, err
		}
		m.Source = manifest.Source{Extractor: "loose", Archive: "."}
		res.Family = FamilyLoose
		if len(skipDirs) > 0 {
			res.Notes = append(res.Notes, "left out (installer or redistributable directories): "+strings.Join(skipDirs, ", "))
		}
		if len(markers) > 0 {
			res.Notes = append(res.Notes, "left out (installer files): "+strings.Join(markers, ", "))
		}
	}
	if plan == nil && splan == nil {
		res.Notes = append(res.Notes, "no registry, INI or shortcut operations recorded")
		res.Notes = append(res.Notes, scriptNotes(fsys)...)
	}
	if len(m.File) == 0 {
		return nil, errors.New("scan: no files to install")
	}
	skipSeen := map[string]bool{}
	for _, f := range m.File {
		base := path.Base(f.To)
		key := manifest.Fold(base) + "\x00" + f.SHA256
		if redistFiles[manifest.Fold(base)] && !skipSeen[key] {
			skipSeen[key] = true
			m.Skip = append(m.Skip, manifest.Skip{Name: base, SHA256: f.SHA256})
		}
	}
	if len(m.Skip) > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("%d redistributable file(s) listed under [[skip]] (matched by name and hash)", len(m.Skip)))
	}
	m.Meta["scan_family"] = res.Family
	if err := m.Validate(); err != nil {
		return nil, fmt.Errorf("scan: draft is invalid: %w", err)
	}
	res.Manifest = m
	return res, nil
}

// redistFiles are runtime libraries Cork provides itself (cork
// docs/install.md, [[skip]]). Folded names.
var redistFiles = map[string]bool{
	"msvcrt.dll": true, "msvcrt20.dll": true, "msvcrt40.dll": true,
	"msvcirt.dll": true, "msvcp50.dll": true, "msvcp60.dll": true, "msvcrt50.dll": true,
	"mfc40.dll": true, "mfc42.dll": true, "mfc42u.dll": true, "mfcans32.dll": true,
	"comctl32.dll": true, "ctl3d32.dll": true, "ctl3dv2.dll": true,
	"dsetup.dll": true, "dsetup32.dll": true, "dxsetup.exe": true, "dxsetup.dll": true,
	"ddraw.dll": true, "dsound.dll": true, "dinput.dll": true, "d3drm.dll": true, "d3dim.dll": true,
}

// installerFile reports installer-internal names, folded.
func installerFile(base string) bool {
	switch manifest.Fold(base) {
	case "setup.exe", "setup.ins", "setup.ini", "setup.lid", "setup.iss", "setup.pkg", "setup.inx",
		"uninst.exe", "_inst32i.ex_", "_isdel.exe", "_setup.dll", "_setup.lib",
		"_sys1.cab", "_user1.cab", "data1.cab", "data1.hdr", "autorun.inf", "autorun.exe":
		return true
	}
	return false
}

// addFile appends one file entry, hashing its content. Names that cannot be
// output paths, and case-fold collisions, are noted and dropped.
func addFile(seen map[string]string, m *manifest.Manifest, res *Result, ex extract.Extractor, from, name string) {
	to := "game/" + name
	if err := manifest.ValidatePath(to); err != nil {
		res.Notes = append(res.Notes, fmt.Sprintf("dropped %q: %v", name, err))
		return
	}
	if prev, ok := seen[manifest.Fold(to)]; ok {
		res.Notes = append(res.Notes, fmt.Sprintf("dropped %q: collides with %q", name, prev))
		return
	}
	seen[manifest.Fold(to)] = to
	rc, err := ex.Open(from)
	if err != nil {
		res.Notes = append(res.Notes, fmt.Sprintf("dropped %q: %v", name, err))
		return
	}
	defer rc.Close()
	h := sha256.New()
	n, err := io.Copy(h, rc)
	if err != nil {
		res.Notes = append(res.Notes, fmt.Sprintf("dropped %q: %v", name, err))
		return
	}
	m.File = append(m.File, manifest.File{
		Media: 1, From: from, Size: n, SHA256: hex.EncodeToString(h.Sum(nil)), To: to,
	})
}
