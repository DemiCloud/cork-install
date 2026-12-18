// SPDX-License-Identifier: LGPL-2.1-or-later

package scan

import (
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"

	"github.com/DemiCloud/cork-install/manifest"
)

// sierraPlan is what a Sierra setup script (SIERRA.INF) does besides copy
// files: where it installs, and the registry and INI values it writes.
type sierraPlan struct {
	dir   string // install directory below the archive's game/, '/' separated
	reg   []manifest.Reg
	ini   []manifest.INI
	notes []string
	title string
}

// findSierraINF returns the path of SIERRA.INF beside a SETUP.SOL.
func findSierraINF(fsys fs.FS) string {
	best := ""
	_ = walk(fsys, func(p string, d fs.DirEntry) error {
		if d.IsDir() || manifest.Fold(path.Base(p)) != "sierra.inf" {
			return nil
		}
		if _, err := fs.Stat(fsys, path.Join(path.Dir(p), "SETUP.SOL")); err != nil {
			if _, err := fs.Stat(fsys, path.Join(path.Dir(p), "setup.sol")); err != nil {
				return nil
			}
		}
		if best == "" || strings.Count(p, "/") < strings.Count(best, "/") {
			best = p
		}
		return nil
	})
	return best
}

// autorunDirName returns DirName from the [Sierra] section of the AUTORUN.INF
// in dir: the install directory name older Sierra discs give when SIERRA.INF
// has no [Setup] section and writes no INI section of its own. "" if absent.
func autorunDirName(fsys fs.FS, dir string) string {
	ents, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return ""
	}
	for _, e := range ents {
		if e.IsDir() || manifest.Fold(e.Name()) != "autorun.inf" {
			continue
		}
		f, err := fsys.Open(path.Join(dir, e.Name()))
		if err != nil {
			return ""
		}
		data, err := io.ReadAll(io.LimitReader(f, 1<<20))
		f.Close()
		if err != nil {
			return ""
		}
		in := false
		for _, ln := range strings.Split(string(data), "\n") {
			ln = strings.TrimSpace(ln)
			if strings.HasPrefix(ln, "[") {
				in = strings.EqualFold(strings.Trim(ln, "[]"), "sierra")
				continue
			}
			if k, v, ok := strings.Cut(ln, "="); in && ok && strings.EqualFold(strings.TrimSpace(k), "dirname") {
				v = strings.TrimSpace(v)
				if v != "" && !strings.ContainsAny(v, `/\:`) && v != "." && v != ".." {
					return v
				}
			}
		}
	}
	return ""
}

// planSierra reads the [Setup] and [Script] sections of SIERRA.INF. The
// install directory is SIERRA\<name> (the setup program's default), where
// name is the section its SIERRA.INI lines write, or the registry product
// key. Only unconditional ADDTOINI lines on files under the install
// directory become ini operations; the registry keys use the Windows 95
// path, as Cork is one.
func planSierra(fsys fs.FS, inf string) (*sierraPlan, error) {
	f, err := fsys.Open(inf)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, 8<<20))
	f.Close()
	if err != nil {
		return nil, err
	}
	setup := map[string]string{}
	type iniLine struct{ file, section, key, value string }
	var ini []iniLine
	var otherINI int
	section := ""
	for _, ln := range strings.Split(string(data), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || ln[0] == ';' {
			continue
		}
		if ln[0] == '[' {
			section = strings.ToLower(strings.Trim(ln, "[]"))
			continue
		}
		switch section {
		case "setup":
			if k, v, ok := strings.Cut(ln, "="); ok {
				setup[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
			}
		case "script":
			rest, ok := strings.CutPrefix(ln, "ADDTOINI ")
			if !ok {
				continue
			}
			f := strings.SplitN(rest, ",", 4)
			if len(f) != 4 {
				continue
			}
			l := iniLine{strings.TrimSpace(f[0]), strings.TrimSpace(f[1]), strings.TrimSpace(f[2]), strings.TrimSpace(f[3])}
			ini = append(ini, l)
		}
	}
	p := &sierraPlan{title: setup["regproductkey"]}
	name := p.title
	for _, l := range ini {
		if strings.HasPrefix(strings.ToUpper(l.file), `*WINDOWSDIR\`) && l.section != "" {
			name = l.section
			break
		}
	}
	if name == "" {
		name = autorunDirName(fsys, path.Dir(inf))
	}
	if name == "" {
		return nil, fmt.Errorf("sierra: %s names no product", inf)
	}
	p.dir = "SIERRA/" + name
	vars := func(s string) string {
		s = strings.ReplaceAll(s, "*DESTDIR", `D:\game\`+strings.ReplaceAll(p.dir, "/", `\`))
		s = strings.ReplaceAll(s, "*SOURCEDIR", `E:`)
		return escapeDollar(strings.ReplaceAll(s, "*CDROMDRIVES", `E:`))
	}
	if key := setup["regproductkey"]; key != "" {
		for i := 0; ; i++ {
			k, ok := setup[fmt.Sprintf("regkey%d", i)]
			if !ok {
				break
			}
			p.reg = append(p.reg, manifest.Reg{
				Key:  `HKEY_LOCAL_MACHINE\Software\SierraOnLine\` + key,
				Name: k, Type: "string", Value: vars(setup[fmt.Sprintf("regvalue%d", i)]),
			})
		}
	}
	for _, l := range ini {
		up := strings.ToUpper(l.file)
		if !strings.HasPrefix(up, `*DESTDIR\`) {
			otherINI++
			continue
		}
		rel := strings.ReplaceAll(l.file[len(`*DESTDIR\`):], `\`, "/")
		p.ini = append(p.ini, manifest.INI{
			File: "game/" + p.dir + "/" + rel, Section: l.section, Key: l.key, Value: vars(l.value),
		})
	}
	if otherINI > 0 {
		p.notes = append(p.notes, fmt.Sprintf("sierra: %d INI line(s) in the Windows directory left out (the output tree holds game files only)", otherINI))
	}
	p.notes = append(p.notes, "sierra: group 1 files only; install-option groups are read from the disc")
	return p, nil
}
