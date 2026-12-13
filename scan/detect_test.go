// SPDX-License-Identifier: LGPL-2.1-or-later

package scan

import (
	"slices"
	"testing"
	"testing/fstest"
)

func TestDetectInstaller(t *testing.T) {
	file := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	ole := string([]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}) + "rest"
	tests := []struct {
		name string
		fs   fstest.MapFS
		want []InstallerKind
	}{
		{"none", fstest.MapFS{"GAME.EXE": file("MZ")}, []InstallerKind{}},
		{"plain setup", fstest.MapFS{"SETUP.EXE": file("MZ nothing")}, []InstallerKind{}},
		{"installshield", fstest.MapFS{"Setup.exe": file("MZ..InstallShield..")}, []InstallerKind{KindInstallShield}},
		{"inno", fstest.MapFS{"setup.exe": file("MZ Inno Setup Setup Data (5.5)")}, []InstallerKind{KindInno}},
		{"nsis", fstest.MapFS{"install.exe": file("MZ\xef\xbe\xad\xdeNullsoftInst")}, []InstallerKind{KindNSIS}},
		{"wise", fstest.MapFS{"win/setup.exe": file("MZ WiseMain")}, []InstallerKind{KindWise}},
		{"msi", fstest.MapFS{"Game.MSI": file(ole)}, []InstallerKind{KindMSI}},
		{"msi without header", fstest.MapFS{"game.msi": file("not ole")}, []InstallerKind{}},
		{"sierra", fstest.MapFS{"SETUP.EXE": file("MZ"), "SETUP.SOL": file("x")}, []InstallerKind{KindSierra}},
		{"sol elsewhere", fstest.MapFS{"a/SETUP.EXE": file("MZ"), "b/SETUP.SOL": file("x")}, []InstallerKind{}},
		{"two kinds", fstest.MapFS{"setup.exe": file("MZ InstallShield"), "x/game.msi": file(ole)}, []InstallerKind{KindInstallShield, KindMSI}},
		{"too deep", fstest.MapFS{"a/b/c/setup.exe": file("MZ InstallShield")}, []InstallerKind{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DetectInstaller(tt.fs)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}
