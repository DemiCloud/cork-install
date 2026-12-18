// SPDX-License-Identifier: LGPL-2.1-or-later

package scan

import (
	"bytes"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	cinstall "github.com/DemiCloud/cork-install"
	"github.com/DemiCloud/cork-install/manifest"
)

func file(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }

func TestIdentityVector(t *testing.T) {
	fsys := fstest.MapFS{
		"SETUP.EXE":        file("setup-bytes\n"),
		"DATA/Level01.DAT": file("level one\n"),
		"DATA/README":      file("readme\n"),
		"EMPTY.BIN":        file(""),
	}
	got, err := Identity(fsys, "EXAMPLE_GAME")
	if err != nil {
		t.Fatal(err)
	}
	want := "sha256:11e6d8ac81d07c754cea155988831f80ce9f548096750ad4076c3f7a5052159e"
	if got != want {
		t.Fatalf("identity %s, want %s", got, want)
	}
}

func TestScanLooseInstallShield3(t *testing.T) {
	fsys := fstest.MapFS{
		"Game.EXE":              file("game"),
		"Data/level.dat":        file("level"),
		"Setup/setup.ins":       file("ins"),
		"Setup/_INST32I.EX_":    file("x"),
		"Setup/setup.exe":       file("s"),
		"Redist/dx.exe":         file("dx"),
		"AUTORUN.INF":           file("a"),
		"Data/con.txt":          file("bad? no, fine"),
		"Data/aux":              file("device name"),
		"Data/trailing.":        file("dot"),
		"Setup/English/foo.dat": file("foo"),
	}
	res, err := Scan(fsys, Options{Label: "G"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Family != FamilyLoose {
		t.Fatalf("family %s", res.Family)
	}
	to := map[string]bool{}
	for _, f := range res.Manifest.File {
		to[f.To] = true
	}
	for _, w := range []string{"game/Game.EXE", "game/Data/level.dat"} {
		if !to[w] {
			t.Errorf("missing %s in %v", w, to)
		}
	}
	for _, bad := range []string{"game/Setup/setup.exe", "game/Redist/dx.exe", "game/AUTORUN.INF", "game/Setup/English/foo.dat"} {
		if to[bad] {
			t.Errorf("%s should be left out", bad)
		}
	}
	notes := strings.Join(res.Notes, "\n")
	for _, w := range []string{"aux", "con.txt", "left out"} {
		if !strings.Contains(notes, w) {
			t.Errorf("notes lack %q:\n%s", w, notes)
		}
	}
}

func TestScanUnknownNeedsForce(t *testing.T) {
	fsys := fstest.MapFS{"INSTALL.EXE": file("i"), "GAME/G.EXE": file("g")}
	res, err := Scan(fsys, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Family != FamilyUnknown || res.Manifest != nil {
		t.Fatalf("got %s %v", res.Family, res.Manifest)
	}
	res, err = Scan(fsys, Options{ForceLoose: true})
	if err != nil || res.Family != FamilyLoose || len(res.Manifest.File) != 2 {
		t.Fatalf("forced: %v %v", err, res)
	}
}

func TestScanSkipsRedistributables(t *testing.T) {
	fsys := fstest.MapFS{"setup.ins": file("i"), "g.exe": file("g"), "bin/DDRAW.DLL": file("rt"), "bin/MSVCRT.DLL": file("rt2")}
	res, err := Scan(fsys, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Manifest.Skip) != 1 || res.Manifest.Skip[0].Name != "DDRAW.DLL" || res.Manifest.Skip[0].SHA256 == "" {
		t.Fatalf("skip %+v", res.Manifest.Skip)
	}
	kept := false
	for _, f := range res.Manifest.File {
		kept = kept || strings.HasSuffix(f.To, "MSVCRT.DLL")
	}
	if !kept {
		t.Fatal("MSVCRT.DLL is not built in and must stay")
	}
	var b bytes.Buffer
	if err := Write(&b, res.Manifest); err != nil {
		t.Fatal(err)
	}
	if _, err := manifest.Parse(&b); err != nil {
		t.Fatal(err)
	}
}

func TestGlobFor(t *testing.T) {
	if g := globFor([]string{"A/Setup1.cab", "A/Setup2.cab", "A/Setup3.cab"}); g != "A/Setup?.cab" {
		t.Fatalf("glob %q", g)
	}
	if g := globFor([]string{"a.cab", "bb.cab"}); g != "" {
		t.Fatalf("glob %q", g)
	}
}

func TestDraftRoundTrips(t *testing.T) {
	res, err := Scan(fstest.MapFS{"setup.ins": file("i"), "g.exe": file("g")}, Options{Label: "G"})
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := Write(&b, res.Manifest); err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Parse(&b)
	if err != nil {
		t.Fatalf("draft does not parse: %v\n%s", err, b.String())
	}
	var w cinstall.MemWriter
	disc := fstest.MapFS{"setup.ins": file("i"), "g.exe": file("g")}
	r, err := cinstall.Replay(m, cinstall.Options{Discs: []fs.FS{disc}}, &w)
	if err != nil {
		t.Fatalf("draft does not replay: %v", err)
	}
	if len(r.Files) != 1 || r.Files[0].Path != "game/g.exe" {
		t.Fatalf("replayed %+v", r.Files)
	}
}
