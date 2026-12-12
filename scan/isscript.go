// SPDX-License-Identifier: LGPL-2.1-or-later

package scan

import (
	"io/fs"
	"sort"
	"strings"

	"github.com/DemiCloud/cork-install/manifest"
)

// Compiled InstallShield 3 scripts (setup.ins) are bytecode with string
// literals inline as 0x61, u16 length, bytes. The function numbers are not
// documented, so the operations themselves cannot be recovered; the literals
// still name the registry keys, INI files and programs the script touches.

// isLiterals returns the printable inline string literals of a script.
func isLiterals(b []byte) []string {
	var out []string
	for i := 0; i+3 <= len(b); {
		if b[i] == 0x61 {
			n := int(b[i+1]) | int(b[i+2])<<8
			if n >= 2 && n <= 300 && i+3+n <= len(b) {
				ok := true
				for _, c := range b[i+3 : i+3+n] {
					if c < 32 || c > 126 {
						ok = false
						break
					}
				}
				if ok {
					out = append(out, string(b[i+3:i+3+n]))
					i += 3 + n
					continue
				}
			}
		}
		i++
	}
	return out
}

var genericProgs = map[string]bool{
	"notepad.exe": true, "explorer.exe": true, "dxsetup.exe": true, "dos4gw.exe": true,
	"regsvr32.exe": true, "setup.exe": true, ".exe": true,
}

// scriptHints classifies the literals of a script into registry keys, INI
// files and programs, leaving out the runtime library's own.
func scriptHints(b []byte) (regs, inis, progs []string) {
	seen := map[string]bool{}
	for _, s := range isLiterals(b) {
		s = strings.TrimSpace(s)
		f := manifest.Fold(s)
		if seen[f] {
			continue
		}
		seen[f] = true
		switch {
		case strings.HasPrefix(f, "software\\") && !strings.Contains(f, "microsoft"):
			regs = append(regs, s)
		case strings.HasSuffix(f, ".ini") && !strings.Contains(f, " ") && f != "corecomp.ini":
			inis = append(inis, s)
		case strings.HasSuffix(f, ".exe") && !strings.Contains(f, " "):
			base := f[strings.LastIndexByte(f, '\\')+1:]
			if !genericProgs[base] && !strings.HasPrefix(base, "uninst") {
				progs = append(progs, s)
			}
		}
	}
	sort.Strings(regs)
	sort.Strings(inis)
	sort.Strings(progs)
	return
}

// scriptNotes reads each setup.ins within three levels (outside redistributable
// directories) and describes what its literals reveal.
func scriptNotes(fsys fs.FS) []string {
	var notes []string
	_ = walk(fsys, func(p string, d fs.DirEntry) error {
		if d.IsDir() || strings.Count(p, "/") > 3 || redistPath(p) || manifest.Fold(p[strings.LastIndexByte(p, '/')+1:]) != "setup.ins" {
			return nil
		}
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			return nil
		}
		regs, inis, progs := scriptHints(b)
		for _, h := range []struct {
			what string
			l    []string
		}{{"registry keys", regs}, {"INI files", inis}, {"programs", progs}} {
			if len(h.l) > 0 {
				notes = append(notes, p+" mentions "+h.what+" (values not recovered, add by hand): "+strings.Join(h.l, ", "))
			}
		}
		return nil
	})
	return notes
}
