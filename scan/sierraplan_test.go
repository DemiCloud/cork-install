// SPDX-License-Identifier: LGPL-2.1-or-later

package scan

import (
	"testing"
	"testing/fstest"
)

const sierraScanINF = "[Setup]\r\nRegProductKey=Example Quest\r\nRegKey0=InstallDir\r\nRegValue0=*DESTDIR\r\n" +
	"RegKey1=SourceDir\r\nRegValue1=*SOURCEDIR\r\n[Script]\r\n" +
	"ADDTOINI *WINDOWSDIR\\SIERRA.INI, Example, InstallPath, *DESTDIR\r\n" +
	"FLAG27 ADDTOINI *DESTDIR\\res.win,Windows,etc,CD:\\res\r\n" +
	"ADDTOINI *DESTDIR\\res.win,Windows,CD:,*CDROMDRIVES\r\n" +
	"[Files]\r\nGAME.EXE,NOARCHIVE,1,4,1\r\n*DESTDIR\\RES.WIN,NOARCHIVE,1,2,1\r\n"

// An older Sierra disc has no [Setup] and no INI section of its own; the
// install directory comes from AUTORUN.INF.
func TestScanSierraAutorunDirName(t *testing.T) {
	inf := "[Script]\r\nADDTOINI *DESTDIR\\res.win,Windows,CD:,*SOURCEDIR\r\n[Files]\r\nGAME.EXE,NOARCHIVE,1,4,1\r\n"
	fsys := fstest.MapFS{
		"SETUP.EXE":   file("s"),
		"SETUP.SOL":   file("x"),
		"SIERRA.INF":  file(inf),
		"GAME.EXE":    file("game"),
		"AUTORUN.INF": file("[autorun]\r\nOpen=a.exe\r\n[Sierra]\r\nTitle=Example\r\nDirName=Examplewin\r\n"),
	}
	res, err := Scan(fsys, Options{Label: "EXAMPLE"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Family != FamilySierra {
		t.Fatalf("family %s, notes %v", res.Family, res.Notes)
	}
	var found bool
	for _, f := range res.Manifest.File {
		found = found || f.To == "game/SIERRA/Examplewin/GAME.EXE"
	}
	if !found {
		t.Fatalf("files %+v", res.Manifest.File)
	}
}

func TestScanSierra(t *testing.T) {
	fsys := fstest.MapFS{
		"SETUP.EXE":    file("s"),
		"SETUP.SOL":    file("x"),
		"SIERRA.INF":   file(sierraScanINF),
		"LANGUAGE.INF": file("l"),
		"GAME.EXE":     file("game"),
		"RES.WIN":      file("rw"),
	}
	res, err := Scan(fsys, Options{Label: "EXAMPLE"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Family != FamilySierra {
		t.Fatalf("family %s, notes %v", res.Family, res.Notes)
	}
	m := res.Manifest
	var to []string
	for _, f := range m.File {
		to = append(to, f.To)
	}
	want := map[string]bool{
		"game/SIERRA/Example/GAME.EXE": true, "game/SIERRA/Example/RES.WIN": true,
		"game/SIERRA/Example/SIERRA.INF": true, "game/SIERRA/Example/LANGUAGE.INF": true,
	}
	if len(to) != len(want) {
		t.Fatalf("files %v", to)
	}
	for _, x := range to {
		if !want[x] {
			t.Fatalf("unexpected %s in %v", x, to)
		}
	}
	if len(m.Reg) != 2 || m.Reg[0].Key != `HKEY_LOCAL_MACHINE\Software\SierraOnLine\Example Quest` ||
		m.Reg[0].Value != `D:\game\SIERRA\Example` || m.Reg[1].Value != "E:" {
		t.Fatalf("reg %+v", m.Reg)
	}
	if len(m.INI) != 1 || m.INI[0].File != "game/SIERRA/Example/res.win" || m.INI[0].Key != "CD:" || m.INI[0].Value != "E:" {
		t.Fatalf("ini %+v", m.INI)
	}
}
