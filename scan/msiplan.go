// SPDX-License-Identifier: LGPL-2.1-or-later

package scan

import (
	"fmt"
	"io/fs"
	"path"
	"strconv"
	"strings"

	"github.com/DemiCloud/cork-install/manifest"
	"github.com/DemiCloud/cork-install/msi"
)

// guestRoot is where [INSTALLDIR] points in the emulated guest.
const guestRoot = `C:\game\`

// msiPlan is what an .msi database says about an install: where each file
// goes and which registry, INI and shortcut operations run.
type msiPlan struct {
	product, version string
	files            map[string]string // folded File key -> path under game/
	reg              []manifest.Reg
	ini              []manifest.INI
	shortcuts        []manifest.Shortcut
	notes            []string
}

type msiTables struct {
	dirs  map[string][2]string // id -> parent, name
	comps map[string]string    // component -> directory id
	files map[string]string    // file key -> path under game/ (original case keys)
	props map[string]string
}

// dirName picks the target long name out of a DefaultDir ("t|T:s|S").
func dirName(def string) string {
	if i := strings.IndexByte(def, ':'); i >= 0 {
		def = def[:i]
	}
	if i := strings.IndexByte(def, '|'); i >= 0 {
		def = def[i+1:]
	}
	if def == "." {
		return ""
	}
	return def
}

func longName(n string) string {
	if i := strings.IndexByte(n, '|'); i >= 0 {
		return n[i+1:]
	}
	return n
}

// dirPath returns the path of directory id below INSTALLDIR; ok is false for
// directories outside it (Windows folders, the source medium).
func (t *msiTables) dirPath(id string) (string, bool) {
	var parts []string
	for i := 0; i < 64; i++ {
		if id == "INSTALLDIR" {
			for l, r := 0, len(parts)-1; l < r; l, r = l+1, r-1 {
				parts[l], parts[r] = parts[r], parts[l]
			}
			return path.Join(parts...), true
		}
		d, ok := t.dirs[id]
		if !ok || d[0] == "" || d[0] == id {
			return "", false
		}
		if d[1] != "" {
			parts = append(parts, d[1])
		}
		id = d[0]
	}
	return "", false
}

var regRoots = map[string]string{
	"0": "HKEY_CLASSES_ROOT", "1": "HKEY_CURRENT_USER",
	"2": "HKEY_LOCAL_MACHINE", "3": "HKEY_USERS", "-1": "HKEY_LOCAL_MACHINE",
}

// expand resolves [Property] and [#FileKey] references. It reports false if
// one cannot be resolved.
func (t *msiTables) expand(s string) (string, bool) {
	var sb strings.Builder
	for {
		i := strings.IndexByte(s, '[')
		if i < 0 {
			sb.WriteString(s)
			return sb.String(), true
		}
		j := strings.IndexByte(s[i:], ']')
		if j < 0 {
			sb.WriteString(s)
			return sb.String(), true
		}
		sb.WriteString(s[:i])
		ref := s[i+1 : i+j]
		s = s[i+j+1:]
		switch {
		case ref == "INSTALLDIR":
			sb.WriteString(guestRoot)
		case ref == "SOURCEDIR":
			sb.WriteString(`D:\`)
		case strings.HasPrefix(ref, "#"):
			p, ok := t.files[ref[1:]]
			if !ok {
				return "", false
			}
			sb.WriteString(guestRoot + strings.ReplaceAll(p, "/", `\`))
		default:
			v, ok := t.props[ref]
			if !ok {
				return "", false
			}
			sb.WriteString(v)
		}
	}
}

func regValue(raw string) (typ string, val any, ok bool) {
	switch {
	case strings.HasPrefix(raw, "#x"):
		h := raw[2:]
		return "binary", strings.ToLower(h), len(h)%2 == 0
	case strings.HasPrefix(raw, "#%"):
		return "expand_string", raw[2:], true
	case strings.HasPrefix(raw, "##"):
		return "string", raw[1:], true
	case strings.HasPrefix(raw, "#"):
		n, err := strconv.ParseInt(raw[1:], 10, 64)
		return "dword", n, err == nil && n >= 0
	}
	return "string", raw, true
}

// findMSIPlan looks for an .msi within three directory levels and plans from
// the first that parses and has an INSTALLDIR.
func findMSIPlan(fsys fs.FS, res *Result) *msiPlan {
	var plan *msiPlan
	_ = walk(fsys, func(p string, d fs.DirEntry) error {
		if plan != nil || d.IsDir() || strings.Count(p, "/") > 2 || !strings.HasSuffix(manifest.Fold(p), ".msi") {
			return nil
		}
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			return nil
		}
		db, err := msi.Open(b)
		if err != nil {
			res.Notes = append(res.Notes, fmt.Sprintf("%s: %v", p, err))
			return nil
		}
		if plan = planFromMSI(db); plan != nil {
			res.Notes = append(res.Notes, "paths, registry, INI and shortcuts from "+p)
		}
		return nil
	})
	return plan
}

func escapeDollar(s string) string { return strings.ReplaceAll(s, "$", "$$") }

func rowGet(t *msi.Table, r []string, col string) string {
	if i := t.Col(col); i >= 0 {
		return r[i]
	}
	return ""
}

// planFromMSI turns the tables of an .msi into a plan. It returns nil if the
// database has no INSTALLDIR to anchor paths on.
func planFromMSI(db *msi.DB) *msiPlan {
	p := &msiPlan{files: map[string]string{}}
	t := &msiTables{dirs: map[string][2]string{}, comps: map[string]string{},
		files: map[string]string{}, props: map[string]string{}}
	if d := db.Tables["Directory"]; d != nil {
		for _, r := range d.Rows {
			t.dirs[r[0]] = [2]string{r[1], dirName(r[2])}
		}
	}
	if _, ok := t.dirs["INSTALLDIR"]; !ok {
		return nil
	}
	if d := db.Tables["Property"]; d != nil {
		for _, r := range d.Rows {
			t.props[r[0]] = r[1]
		}
	}
	p.product, p.version = t.props["ProductName"], t.props["ProductVersion"]
	if c := db.Tables["Component"]; c != nil {
		for _, r := range c.Rows {
			t.comps[r[0]] = rowGet(c, r, "Directory_")
		}
	}
	outside := 0
	if f := db.Tables["File"]; f != nil {
		for _, r := range f.Rows {
			dir, ok := t.dirPath(t.comps[rowGet(f, r, "Component_")])
			if !ok {
				outside++
				continue
			}
			rel := path.Join(dir, longName(rowGet(f, r, "FileName")))
			t.files[r[0]] = rel
			p.files[manifest.Fold(r[0])] = rel
		}
	}
	if outside > 0 {
		p.notes = append(p.notes, fmt.Sprintf("msi: %d file(s) install outside INSTALLDIR (Windows folders) and are left out", outside))
	}

	// Registry: components outside INSTALLDIR still own registry rows.
	if rt := db.Tables["Registry"]; rt != nil {
		skipped := 0
		for _, r := range rt.Rows {
			root, ok := regRoots[rowGet(rt, r, "Root")]
			key, kok := t.expand(rowGet(rt, r, "Key"))
			name := rowGet(rt, r, "Name")
			raw := rowGet(rt, r, "Value")
			if !ok || !kok || name == "-" || name == "+" || name == "*" || raw == "" {
				skipped++
				continue
			}
			if name == "" {
				name = "@"
			}
			typ, val, vok := regValue(raw)
			if typ == "string" || typ == "expand_string" {
				s, sok := t.expand(val.(string))
				if !sok {
					skipped++
					continue
				}
				val = escapeDollar(s)
			} else if !vok {
				skipped++
				continue
			}
			p.reg = append(p.reg, manifest.Reg{Key: root + `\` + key, Name: name, Type: typ, Value: val})
		}
		if skipped > 0 {
			p.notes = append(p.notes, fmt.Sprintf("msi: %d registry row(s) skipped (empty keys, unresolved properties)", skipped))
		}
	}

	if it := db.Tables["IniFile"]; it != nil {
		for _, r := range it.Rows {
			dir, ok := t.dirPath(rowGet(it, r, "DirProperty"))
			if !ok || rowGet(it, r, "Action") != "0" {
				continue
			}
			v, vok := t.expand(rowGet(it, r, "Value"))
			if !vok {
				continue
			}
			p.ini = append(p.ini, manifest.INI{
				File:    "game/" + path.Join(dir, longName(rowGet(it, r, "FileName"))),
				Section: rowGet(it, r, "Section"), Key: rowGet(it, r, "Key"), Value: escapeDollar(v),
			})
		}
	}

	if st := db.Tables["Shortcut"]; st != nil {
		for _, r := range st.Rows {
			tgt := rowGet(st, r, "Target")
			if !strings.HasPrefix(tgt, "[#") || !strings.HasSuffix(tgt, "]") {
				continue // advertised (feature) shortcut
			}
			rel, ok := t.files[tgt[2:len(tgt)-1]]
			if !ok || manifest.Fold(path.Base(rel)) == "msiexec.exe" {
				continue
			}
			wd := ""
			if d, ok := t.dirPath(rowGet(st, r, "WkDir")); ok {
				wd = path.Join("game", d)
			}
			p.shortcuts = append(p.shortcuts, manifest.Shortcut{
				Name: longName(rowGet(st, r, "Name")), Target: "game/" + rel,
				Args: escapeDollar(rowGet(st, r, "Arguments")), Workdir: wd,
			})
		}
	}
	return p
}
