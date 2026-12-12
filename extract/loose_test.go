// SPDX-License-Identifier: LGPL-2.1-or-later

package extract

import (
	"errors"
	"io"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
)

func read(t *testing.T, e Extractor, name string) (string, error) {
	t.Helper()
	rc, err := e.Open(name)
	if err != nil {
		return "", err
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	return string(b), err
}

func TestLooseCaseInsensitive(t *testing.T) {
	fsys := fstest.MapFS{
		"Disc/Setup/Game.EXE": {Data: []byte("a")},
		"Disc/data/L1.dat":    {Data: []byte("bb")},
		"other.txt":           {Data: []byte("c")},
	}
	l, err := NewLoose(fsys, "disc")
	if err != nil {
		t.Fatal(err)
	}
	if s, err := read(t, l, "SETUP/game.exe"); err != nil || s != "a" {
		t.Fatalf("got %q %v", s, err)
	}
	if _, err := read(t, l, "other.txt"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("outside root: %v", err)
	}
	for _, bad := range []string{"../other.txt", "setup/../data/l1.dat", "", "setup//game.exe", "setup"} {
		if _, err := read(t, l, bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	ents, err := l.List()
	if err != nil || len(ents) != 2 || ents[0].Name != "Setup/Game.EXE" || ents[1].Size != 2 {
		t.Fatalf("list: %v %v", ents, err)
	}
	if _, err := NewLoose(fsys, "missing"); err == nil {
		t.Fatal("missing root accepted")
	}
}

func TestLooseAmbiguousAndSymlink(t *testing.T) {
	fsys := fstest.MapFS{"A.txt": {Data: []byte("1")}, "a.TXT": {Data: []byte("2")}, "ok": {Data: []byte("3")}}
	l, _ := NewLoose(fsys, ".")
	if _, err := read(t, l, "a.txt"); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("ambiguous: %v", err)
	}
	if s, err := read(t, l, "OK"); err != nil || s != "3" {
		t.Fatal(s, err)
	}
	fsys["link"] = &fstest.MapFile{Mode: fs.ModeSymlink, Data: []byte("ok")}
	l, _ = NewLoose(fsys, ".")
	if _, err := read(t, l, "ok"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlink: %v", err)
	}
}

func TestNew(t *testing.T) {
	if _, err := New("installshield", "x.cab", fstest.MapFS{}); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
	if _, err := New("zip", "x", fstest.MapFS{}); err == nil {
		t.Fatal("unknown kind accepted")
	}
	if _, err := New("loose", ".", nil); err == nil {
		t.Fatal("nil fs accepted")
	}
}
