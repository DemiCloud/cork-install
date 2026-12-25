// SPDX-License-Identifier: LGPL-2.1-or-later

package extract

import (
	"io"
	"strings"
	"testing"
	"testing/fstest"
)

// Cabinets whose prev/next names chain into a cycle must fail, not hang.
func TestCabSetChainLoop(t *testing.T) {
	data := []byte("0123456789")
	blks := wireBlocks(cabNone, data)
	ca := mkSpanCab(cabNone, "SETUP2.CAB", "SETUP2.CAB", []spanFile{
		{"x.dat", len(data), 0, 0xFFFE},
	}, blks)
	cb := mkSpanCab(cabNone, "SETUP1.CAB", "SETUP1.CAB", []spanFile{
		{"x.dat", len(data), 0, 0xFFFD},
	}, blks)
	fsys := fstest.MapFS{
		"SETUP1.CAB": {Data: ca},
		"SETUP2.CAB": {Data: cb},
	}
	x, err := NewCabSet(fsys, "SETUP?.CAB")
	if err != nil {
		t.Fatal(err)
	}
	r, err := x.Open("x.dat")
	if err == nil {
		_, err = io.ReadAll(r)
	}
	if err == nil || !strings.Contains(err.Error(), "loops") {
		t.Fatalf("err = %v, want chain loop error", err)
	}
}
