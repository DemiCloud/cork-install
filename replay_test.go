// SPDX-License-Identifier: LGPL-2.1-or-later

package install

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/DemiCloud/cork-install/manifest"
)

func sha(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

const head = `schema_version = 1
[[media]]
disc = 1
label = "D"
identity = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
[source]
extractor = "loose"
archive = "."
`

func fileTOML(from, to string, data []byte, extra string) string {
	return fmt.Sprintf("\n[[file]]\nfrom = %q\nto = %q\nsize = %d\nsha256 = %q\n%s", from, to, len(data), sha(data), extra)
}

func parse(t *testing.T, s string) *manifest.Manifest {
	t.Helper()
	m, err := manifest.Parse(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func disc(files map[string]string) []fstest.MapFS {
	fsys := fstest.MapFS{}
	for k, v := range files {
		fsys[k] = &fstest.MapFile{Data: []byte(v)}
	}
	return []fstest.MapFS{fsys}
}

func run(t *testing.T, mf string, files map[string]string, opt Options) (*Result, *MemWriter, error) {
	t.Helper()
	d := disc(files)
	opt.Discs = []fs.FS{d[0]}
	w := &MemWriter{}
	res, err := Replay(parse(t, mf), opt, w)
	return res, w, err
}

func TestReplayBasic(t *testing.T) {
	exe, dat := []byte("EXE!"), []byte("level data")
	mf := head + fileTOML("Setup/GAME.EXE", "Game/game.exe", exe, "") + fileTOML("data/l1.dat", "Game/Data/L1.DAT", dat, "")
	res, w, err := run(t, mf, map[string]string{"setup/game.exe": "EXE!", "DATA/L1.DAT": "level data"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if string(w.Files["Game/game.exe"]) != "EXE!" || string(w.Files["Game/Data/L1.DAT"]) != "level data" {
		t.Fatalf("tree: %v", w.Files)
	}
	res2, _, err := run(t, mf, map[string]string{"setup/game.exe": "EXE!", "DATA/L1.DAT": "level data"}, Options{})
	if err != nil || res.Hash != res2.Hash || !strings.HasPrefix(res.Hash, "sha256:") {
		t.Fatalf("hash not deterministic: %v %v %v", res.Hash, res2.Hash, err)
	}
}

func TestReplayVerifyBeforeWrite(t *testing.T) {
	a, b := []byte("aaaa"), []byte("bbbb")
	mf := head + fileTOML("a", "a", a, "") + fileTOML("b", "b", b, "")
	_, w, err := run(t, mf, map[string]string{"a": "aaaa", "b": "bXbb", "c": "x"}, Options{})
	if err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("err = %v", err)
	}
	if len(w.Files) != 0 {
		t.Fatalf("wrote before verifying: %v", w.Files)
	}
	// All problems reported together.
	_, _, err = run(t, mf, map[string]string{"a": "aXaa"}, Options{})
	if err == nil || !strings.Contains(err.Error(), "sha256 mismatch") || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("want both errors, got %v", err)
	}
}

func TestReplaySizeLimits(t *testing.T) {
	d := []byte("abcd")
	mf := head + fileTOML("a", "a", d, "")
	if _, _, err := run(t, mf, map[string]string{"a": "abcdefgh"}, Options{}); err == nil || !strings.Contains(err.Error(), "size") {
		t.Fatalf("oversize source: %v", err)
	}
	if _, _, err := run(t, mf, map[string]string{"a": "abcd"}, Options{MaxFileSize: 3}); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("limit: %v", err)
	}
	if _, _, err := run(t, mf, map[string]string{"a": "ab"}, Options{}); err == nil {
		t.Fatal("short source accepted")
	}
}

func TestReplayComponentsSkipCleanup(t *testing.T) {
	d := []byte("x")
	mf := strings.Replace(head, "[[media]]", `cleanup = ["tmp.bin"]`+"\n[[media]]", 1)
	mf += "\n[[component]]\nname = \"main\"\ndefault = true\n[[component]]\nname = \"fr\"\n"
	mf += fileTOML("a", "a.dat", d, "component = \"main\"\n")
	mf += fileTOML("a", "fr.dat", d, "component = \"fr\"\n")
	mf += fileTOML("a", "tmp.bin", d, "")
	mf += fileTOML("a", "sys/MSVCRT.DLL", d, "")
	mf += "\n[[skip]]\nname = \"msvcrt.dll\"\n"
	src := map[string]string{"a": "x"}
	res, w, err := run(t, mf, src, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(w.Files) != 1 || w.Files["a.dat"] == nil {
		t.Fatalf("files: %v", w.Files)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "MSVCRT") {
		t.Fatalf("warnings: %v", res.Warnings)
	}
	_, w, err = run(t, mf, src, Options{Components: []string{"fr"}})
	if err != nil || len(w.Files) != 1 || w.Files["fr.dat"] == nil {
		t.Fatalf("fr: %v %v", w.Files, err)
	}
	if _, _, err = run(t, mf, src, Options{Components: []string{"nope"}}); err == nil {
		t.Fatal("unknown component accepted")
	}
}

func TestReplaySkipHash(t *testing.T) {
	d := []byte("x")
	mf := head + fileTOML("a", "sys/a.dll", d, "") + fmt.Sprintf("\n[[skip]]\nname = \"A.DLL\"\nsha256 = %q\n", sha([]byte("other")))
	_, w, err := run(t, mf, map[string]string{"a": "x"}, Options{})
	if err != nil || len(w.Files) != 1 {
		t.Fatalf("skip with a different hash must not apply: %v %v", w.Files, err)
	}
	mf = head + fileTOML("a", "sys/a.dll", d, "") + fmt.Sprintf("\n[[skip]]\nname = \"A.DLL\"\nsha256 = %q\n", sha(d))
	_, w, err = run(t, mf, map[string]string{"a": "x"}, Options{})
	if err != nil || len(w.Files) != 0 {
		t.Fatalf("skip with the same hash must apply: %v %v", w.Files, err)
	}
}

func TestReplayINI(t *testing.T) {
	d := []byte("[Video]\r\nMode=1\r\n\r\n[Sound]\r\nvol=5\r\n")
	mf := head + fileTOML("g.ini", "Game/g.ini", d, "")
	for _, op := range [][3]string{{"video", "mode", "2"}, {"Video", "Depth", "16"}, {"New", "k", "v"}, {"sound", "VOL", "9"}} {
		mf += fmt.Sprintf("\n[[ini]]\nfile = \"game/G.INI\"\nsection = %q\nkey = %q\nvalue = %q\n", op[0], op[1], op[2])
	}
	mf += "\n[[ini]]\nfile = \"fresh.ini\"\nsection = \"A\"\nkey = \"k\"\nvalue = \"1\"\n"
	res, w, err := run(t, mf, map[string]string{"g.ini": string(d)}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := "[Video]\r\nMode=2\r\nDepth=16\r\n\r\n[Sound]\r\nvol=9\r\n[New]\r\nk=v\r\n"
	if got := string(w.Files["Game/g.ini"]); got != want {
		t.Fatalf("edited ini:\n%q\nwant\n%q", got, want)
	}
	if got := string(w.Files["fresh.ini"]); got != "[A]\r\nk=1\r\n" {
		t.Fatalf("new ini: %q", got)
	}
	if strings.Join(res.INI, ",") != "fresh.ini,Game/g.ini" {
		t.Fatalf("ini list: %v", res.INI)
	}
}

func TestReplayRegAndPlaceholders(t *testing.T) {
	mf := head + `
[[reg]]
key = 'HKEY_CURRENT_USER\K'
name = 'p'
type = 'string'
value = '${dir}\x'

[[reg]]
key = 'HKEY_CURRENT_USER\K'
name = 's'
type = 'string'
value = '${serial}'

[placeholder.dir]
description = "d"
default = "C:"

[placeholder.serial]
description = "s"
`
	if _, _, err := run(t, mf, nil, Options{}); err == nil || !strings.Contains(err.Error(), `"serial" has no value`) {
		t.Fatalf("missing placeholder: %v", err)
	}
	res, w, err := run(t, mf, nil, Options{Placeholders: map[string]string{"serial": "", "dir": "D:"}})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(w.Files[RegFile], []byte(`"p"="D:\\x"`)) || !bytes.Equal(res.Reg, w.Files[RegFile]) {
		t.Fatalf("reg: %q", w.Files[RegFile])
	}
	if _, _, err := run(t, mf, nil, Options{Placeholders: map[string]string{"serial": "1", "extra": "1"}}); err == nil {
		t.Fatal("unknown placeholder accepted")
	}
	if _, _, err := run(t, mf, nil, Options{Placeholders: map[string]string{"serial": "a\nb"}}); err == nil {
		t.Fatal("control character accepted")
	}
}

func TestReplayOutputHash(t *testing.T) {
	d := []byte("x")
	base := head + fileTOML("a", "a", d, "")
	res, _, err := run(t, base, map[string]string{"a": "x"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	good := base + fmt.Sprintf("\n[output]\nhash = %q\n", res.Hash)
	if _, _, err := run(t, good, map[string]string{"a": "x"}, Options{}); err != nil {
		t.Fatalf("matching hash: %v", err)
	}
	bad := base + "\n[output]\nhash = \"sha256:" + strings.Repeat("0", 64) + "\"\n"
	if _, _, err := run(t, bad, map[string]string{"a": "x"}, Options{}); err == nil || !strings.Contains(err.Error(), "output hash") {
		t.Fatalf("mismatch: %v", err)
	}
}

func TestReplayRegCollision(t *testing.T) {
	d := []byte("x")
	mf := head + fileTOML("a", "install.reg", d, "") + "\n[[reg]]\nkey = 'HKEY_CURRENT_USER\\K'\nname = 'p'\ntype = 'string'\nvalue = 'v'\n"
	if _, _, err := run(t, mf, map[string]string{"a": "x"}, Options{}); err == nil || !strings.Contains(err.Error(), "INSTALL.REG") {
		t.Fatalf("collision: %v", err)
	}
}

func TestReplayUnsupportedExtractor(t *testing.T) {
	d := []byte("x")
	mf := strings.Replace(head, `"loose"`, `"inno"`, 1)
	mf = strings.Replace(mf, `archive = "."`, `archive = "data1.cab"`, 1) + fileTOML("a", "a", d, "")
	if _, _, err := run(t, mf, map[string]string{"a": "x"}, Options{}); err == nil || !strings.Contains(err.Error(), "not implemented") {
		t.Fatalf("err = %v", err)
	}
}

func TestReplayDiscMissing(t *testing.T) {
	d := []byte("x")
	mf := head + "\n[[media]]\ndisc = 2\nlabel = \"D2\"\nidentity = \"sha256:" + strings.Repeat("0", 64) + "\"\n"
	mf = strings.Replace(mf, "\n[source]", "\n[source]", 1)
	mf += fileTOML("a", "a", d, "media = 2\n")
	if _, _, err := run(t, mf, map[string]string{"a": "x"}, Options{}); err == nil || !strings.Contains(err.Error(), "disc 2") {
		t.Fatalf("err = %v", err)
	}
}

func TestReplayDirs(t *testing.T) {
	d := []byte("x")
	mf := head + "\n[[component]]\nname = \"main\"\ndefault = true\n[[component]]\nname = \"fr\"\n"
	mf += fileTOML("a", "Game/a.dat", d, "")
	mf += "\n[[dir]]\nto = \"Game/SCRATCH\"\n\n[[dir]]\nto = \"Game/Data\"\ncomponent = \"main\"\n"
	mf += "\n[[dir]]\nto = \"Game/Fr\"\ncomponent = \"fr\"\n"
	res, w, err := run(t, mf, map[string]string{"a": "x"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(res.Dirs, ","); got != "Game/Data,Game/SCRATCH" {
		t.Fatalf("dirs: %q", got)
	}
	if len(w.Files) != 1 {
		t.Fatalf("a dir wrote a file: %v", w.Files)
	}
	res, _, err = run(t, mf, map[string]string{"a": "x"}, Options{Components: []string{"fr"}})
	if err != nil || strings.Join(res.Dirs, ",") != "Game/Fr,Game/SCRATCH" {
		t.Fatalf("fr dirs: %v %v", res.Dirs, err)
	}
}
