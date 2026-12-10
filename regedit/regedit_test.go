// SPDX-License-Identifier: LGPL-2.1-or-later

package regedit

import (
	"bytes"
	"strings"
	"testing"

	"github.com/DemiCloud/cork-install/manifest"
)

func write(t *testing.T, regs []manifest.Reg) string {
	t.Helper()
	var b bytes.Buffer
	if err := Write(&b, regs); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestEmpty(t *testing.T) {
	if got := write(t, nil); got != "REGEDIT4\r\n" {
		t.Fatalf("got %q", got)
	}
}

func TestTypesAndSort(t *testing.T) {
	regs := []manifest.Reg{
		{Key: `HKEY_LOCAL_MACHINE\Software\Zed`, Name: "b", Type: "dword", Value: int64(255)},
		{Key: `HKEY_LOCAL_MACHINE\Software\Zed`, Name: "", Type: "string", Value: `C:\Games\"X"`},
		{Key: `HKEY_LOCAL_MACHINE\SOFTWARE\Acme`, Name: "Path", Type: "expand_string", Value: "%PATH%"},
		{Key: `HKEY_LOCAL_MACHINE\software\acme`, Name: "List", Type: "multi_string", Value: []any{"a", "b"}},
		{Key: `HKEY_LOCAL_MACHINE\Software\Zed`, Name: "a", Type: "binary", Value: "00ff10"},
		{Key: `HKEY_LOCAL_MACHINE\Software\Zed`, Name: "empty", Type: "binary", Value: ""},
	}
	want := "REGEDIT4\r\n" +
		"\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Acme]\r\n" +
		"\"List\"=hex(7):61,00,62,00,00\r\n" +
		"\"Path\"=hex(2):25,50,41,54,48,25,00\r\n" +
		"\r\n[HKEY_LOCAL_MACHINE\\Software\\Zed]\r\n" +
		"@=\"C:\\\\Games\\\\\\\"X\\\"\"\r\n" +
		"\"a\"=hex:00,ff,10\r\n" +
		"\"b\"=dword:000000ff\r\n" +
		"\"empty\"=hex:\r\n"
	if got := write(t, regs); got != want {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
}

func TestDefaultSortsFirst(t *testing.T) {
	regs := []manifest.Reg{
		{Key: `HKEY_CURRENT_USER\K`, Name: " x", Type: "string", Value: "1"},
		{Key: `HKEY_CURRENT_USER\K`, Name: "@", Type: "string", Value: "d"},
	}
	want := "REGEDIT4\r\n\r\n[HKEY_CURRENT_USER\\K]\r\n@=\"d\"\r\n\" x\"=\"1\"\r\n"
	if got := write(t, regs); got != want {
		t.Fatalf("got %q", got)
	}
}

func TestWrapBoundary(t *testing.T) {
	// "@=hex:" is 6 columns; 24 bytes end at exactly column 77 (no wrap),
	// the 25th byte forces a wrap before byte 24 (index 23).
	k := `HKEY_CURRENT_USER\K`
	mk := func(n int) string {
		return write(t, []manifest.Reg{{Key: k, Type: "binary", Value: strings.Repeat("aa", n)}})
	}
	head := "REGEDIT4\r\n\r\n[HKEY_CURRENT_USER\\K]\r\n@=hex:"
	if got, want := mk(24), head+strings.Repeat("aa,", 23)+"aa\r\n"; got != want {
		t.Fatalf("24 bytes:\n%q\nwant\n%q", got, want)
	}
	want := head + strings.Repeat("aa,", 23) + "\\\r\n  aa,aa\r\n"
	if got := mk(25); got != want {
		t.Fatalf("25 bytes:\n%q\nwant\n%q", got, want)
	}
}

func TestErrors(t *testing.T) {
	bad := []manifest.Reg{
		{Key: `HKEY_CURRENT_USER\K`, Type: "dword", Value: int64(-1)},
		{Key: `HKEY_CURRENT_USER\K`, Type: "dword", Value: 1.5},
		{Key: `HKEY_CURRENT_USER\K`, Type: "binary", Value: "abc"},
		{Key: `HKEY_CURRENT_USER\K`, Type: "string", Value: "a\x00b"},
		{Key: `HKEY_CURRENT_USER\K`, Type: "bogus", Value: "x"},
	}
	for i, r := range bad {
		if err := Write(&bytes.Buffer{}, []manifest.Reg{r}); err == nil {
			t.Errorf("case %d: want error", i)
		}
	}
	dup := []manifest.Reg{
		{Key: `HKEY_CURRENT_USER\K`, Name: "A", Type: "string", Value: "1"},
		{Key: `hkey_current_user\k`, Name: "a", Type: "string", Value: "2"},
	}
	if err := Write(&bytes.Buffer{}, dup); err == nil {
		t.Error("duplicate: want error")
	}
}
