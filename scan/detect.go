// SPDX-License-Identifier: LGPL-2.1-or-later

package scan

import (
	"bytes"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"
)

// InstallerKind names an installer technology recognised on a disc.
type InstallerKind string

// The kinds DetectInstaller reports.
const (
	KindInstallShield InstallerKind = "installshield"
	KindInno          InstallerKind = "inno"
	KindNSIS          InstallerKind = "nsis"
	KindWise          InstallerKind = "wise"
	KindMSI           InstallerKind = "msi"
	KindSierra        InstallerKind = "sierra"
)

// detectRead caps how much of each installer program is searched.
const detectRead = 8 << 20

var oleHeader = []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}

// signatures maps a kind to the byte strings that identify it inside an
// installer program.
var signatures = []struct {
	kind InstallerKind
	pats []string
}{
	{KindInno, []string{"Inno Setup Setup Data", "InnoSetupVersion", "Inno Setup Messages"}},
	{KindNSIS, []string{"NullsoftInst"}},
	{KindWise, []string{"WiseMain", "Wise Installation Wizard"}},
	{KindInstallShield, []string{"InstallShield"}},
}

// DetectInstaller reports which installer technologies the installer
// programs (setup.exe and kin, .msi files) within two directory levels of
// fsys's root belong to, sorted. It looks at signatures only and runs
// nothing; a disc may show several kinds.
func DetectInstaller(fsys fs.FS) ([]InstallerKind, error) {
	found := map[InstallerKind]bool{}
	hasSOL := map[string]bool{} // directories holding setup.sol
	var programs []string       // setup.exe and install.exe, for Sierra
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != "." && strings.Count(p, "/") >= 2 {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		base := strings.ToLower(path.Base(p))
		switch {
		case base == "setup.sol":
			hasSOL[path.Dir(p)] = true
		case strings.HasSuffix(base, ".msi"):
			if head := readHead(fsys, p, len(oleHeader)); bytes.Equal(head, oleHeader) {
				found[KindMSI] = true
			}
		case base == "setup.exe" || base == "install.exe" || base == "setup95.exe" || base == "setup32.exe" || base == "instmsi.exe":
			if base == "setup.exe" || base == "install.exe" {
				programs = append(programs, p)
			}
			data := readHead(fsys, p, detectRead)
			for _, s := range signatures {
				for _, pat := range s.pats {
					if bytes.Contains(data, []byte(pat)) {
						found[s.kind] = true
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, p := range programs {
		if hasSOL[path.Dir(p)] {
			found[KindSierra] = true
		}
	}
	kinds := make([]InstallerKind, 0, len(found))
	for k := range found {
		kinds = append(kinds, k)
	}
	sort.Slice(kinds, func(i, j int) bool { return kinds[i] < kinds[j] })
	return kinds, nil
}

// readHead returns up to n bytes of the file, or nil if it cannot be read.
func readHead(fsys fs.FS, p string, n int) []byte {
	f, err := fsys.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(n)))
	if err != nil {
		return nil
	}
	return b
}
