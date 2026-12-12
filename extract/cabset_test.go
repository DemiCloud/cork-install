// SPDX-License-Identifier: LGPL-2.1-or-later

package extract

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

func TestCabSet(t *testing.T) {
	fsys := fstest.MapFS{
		"disc/Setup1.cab": {Data: makeCab([]tfile{{"a/one.dat", []byte("one")}}, 1, false)},
		"disc/Setup2.cab": {Data: makeCab([]tfile{{"Two.dat", []byte("two")}}, 0, true)},
		"disc/Other.cab":  {Data: makeCab([]tfile{{"x.dat", []byte("x")}}, 0, false)},
	}
	x, err := New("cab", "disc/SETUP?.CAB", fsys)
	if err != nil {
		t.Fatal(err)
	}
	es, err := x.List()
	if err != nil || len(es) != 2 || es[0].Name != "Two.dat" || es[1].Name != "a/one.dat" {
		t.Fatalf("List = %v, %v", es, err)
	}
	for name, want := range map[string]string{"A/ONE.DAT": "one", "two.dat": "two"} {
		r, err := x.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(r)
		if string(got) != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if _, err := x.Open("x.dat"); err == nil {
		t.Error("file from non-matching cabinet opened")
	}
}

// TestCabSetFixture compares a real cabinet set with cabextract's output:
// CORK_CABSET=<dir>/Setup?.cab CORK_CABSET_OUT=<cabextract -d dir>.
func TestCabSetFixture(t *testing.T) {
	pat, out := os.Getenv("CORK_CABSET"), os.Getenv("CORK_CABSET_OUT")
	if pat == "" || out == "" {
		t.Skip("CORK_CABSET / CORK_CABSET_OUT not set")
	}
	x, err := NewCabSet(os.DirFS(filepath.Dir(pat)), filepath.Base(pat))
	if err != nil {
		t.Fatal(err)
	}
	es, err := x.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		want, err := os.ReadFile(filepath.Join(out, e.Name))
		if err != nil {
			t.Fatal(err)
		}
		r, err := x.Open(e.Name)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(r)
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs (%d vs %d bytes)", e.Name, len(got), len(want))
		}
	}
	t.Logf("%d files compared", len(es))
}

func TestCabSetErrors(t *testing.T) {
	fsys := fstest.MapFS{
		"Setup1.cab": {Data: makeCab([]tfile{{"dup.dat", []byte("1")}}, 0, false)},
		"Setup2.cab": {Data: makeCab([]tfile{{"DUP.dat", []byte("2")}}, 0, false)},
	}
	x, err := NewCabSet(fsys, "Setup?.cab")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.List(); err == nil || !strings.Contains(err.Error(), "several cabinets") {
		t.Errorf("List err = %v", err)
	}
	if _, err := x.Open("dup.dat"); err == nil {
		t.Error("ambiguous Open succeeded")
	}
	if _, err := NewCabSet(fsys, "None?.cab"); err == nil || !strings.Contains(err.Error(), "no cabinet matches") {
		t.Errorf("no-match err = %v", err)
	}
}
