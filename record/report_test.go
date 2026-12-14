// SPDX-License-Identifier: LGPL-2.1-or-later

package record

import (
	"reflect"
	"strings"
	"testing"
)

const sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestParse(t *testing.T) {
	ok := "[meta]\nruns = 2\n[[file]]\npath = \"game/a.dat\"\nsize = 3\nsha256 = \"" + sha + "\"\n" +
		"[[reg]]\nkey = \"HKEY_LOCAL_MACHINE\\\\SOFTWARE\\\\Example\"\nname = \"Dir\"\ntype = \"sz\"\nvalue = \"C:\\\\Game\"\n" +
		"[[shortcut]]\nname = \"Example\"\ntarget = \"game/a.exe\"\n"
	r, err := Parse(strings.NewReader(ok))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.File) != 1 || r.Reg[0].Value != `C:\Game` || r.Meta.Runs != 2 {
		t.Fatalf("bad parse: %+v", r)
	}
	bad := map[string]string{
		"runs 0":    "[meta]\nruns = 0\n",
		"traversal": "[meta]\nruns = 1\n[[file]]\npath = \"../x\"\nsize = 1\nsha256 = \"" + sha + "\"\n",
		"absolute":  "[meta]\nruns = 1\n[[file]]\npath = \"/x\"\nsize = 1\nsha256 = \"" + sha + "\"\n",
		"backslash": "[meta]\nruns = 1\n[[file]]\npath = \"a\\\\b\"\nsize = 1\nsha256 = \"" + sha + "\"\n",
		"bad sha":   "[meta]\nruns = 1\n[[file]]\npath = \"x\"\nsize = 1\nsha256 = \"ABC\"\n",
		"unknown":   "[meta]\nruns = 1\nbogus = 1\n",
		"reg type":  "[meta]\nruns = 1\n[[reg]]\nkey = \"K\"\ntype = \"x\"\n",
		"ini empty": "[meta]\nruns = 1\n[[ini]]\nfile = \"a.ini\"\n",
		"lnk name":  "[meta]\nruns = 1\n[[shortcut]]\nname = \"a/b\"\n",
	}
	for n, in := range bad {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("%s: expected error", n)
		}
	}
}

func TestAgree(t *testing.T) {
	mk := func(val string, size int64) *Report {
		return &Report{
			Meta:     Meta{Input: "in", Runs: 1},
			File:     []File{{"a", 1, sha}, {"b", size, sha}},
			Reg:      []Reg{{"HKLM\\X", "n", "sz", val}, {"HKLM\\Y", "m", "dword", int64(1)}},
			INI:      []INI{{"w.ini", "S", "K", val}},
			Shortcut: []Shortcut{{"Game", "t", "", val}},
			Deleted:  []Deleted{{"tmp"}},
		}
	}
	a, b := mk("v", 2), mk("w", 3)
	b.Reg[1].Key = "hklm\\y" // case-insensitive key
	got := Agree(a, b)
	if got.Meta.Runs != 2 || got.Meta.Input != "in" {
		t.Fatalf("meta %+v", got.Meta)
	}
	if len(got.File) != 1 || got.File[0].Path != "a" {
		t.Errorf("files %+v", got.File)
	}
	if len(got.Reg) != 1 || got.Reg[0].Name != "m" {
		t.Errorf("reg %+v", got.Reg)
	}
	if len(got.INI) != 0 || len(got.Shortcut) != 0 || len(got.Deleted) != 1 {
		t.Errorf("ini/shortcut/deleted %+v", got)
	}
	one := Agree(a)
	if one.Meta.Runs != 1 || !reflect.DeepEqual(one.File, a.File) {
		t.Errorf("single run %+v", one)
	}
	if z := Agree(); z.Meta.Runs != 0 || len(z.File) != 0 {
		t.Errorf("zero runs %+v", z)
	}
}

func TestDropVolatile(t *testing.T) {
	cases := []struct {
		key  string
		drop bool
	}{
		{`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Game`, true},
		{`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, true},
		{`HKEY_LOCAL_MACHINE\SOFTWARE\Example\Uninstaller`, false},
		{`HKEY_LOCAL_MACHINE\SOFTWARE\Example\RecentDocs`, true},
		{`HKEY_LOCAL_MACHINE\SOFTWARE\Example\FileMRU`, true},
		{`HKEY_LOCAL_MACHINE\SOFTWARE\Example\MRUList`, true},
		{`HKEY_LOCAL_MACHINE\SOFTWARE\Example\Murmur`, false},
		{`HKEY_LOCAL_MACHINE\SOFTWARE\Example\Explorer\Streams\Desktop`, true},
		{`HKEY_LOCAL_MACHINE\SOFTWARE\Example\Explorer\Other`, false},
		{`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Installer\Products`, true},
		{`HKEY_LOCAL_MACHINE\SOFTWARE\Example\Shell Folders`, true},
		{`HKEY_LOCAL_MACHINE\SOFTWARE\Example\Game`, false},
		{`HKEY_CURRENT_USER\Software\Example\Game`, false},
		{`HKEY_USERS\.Default\Software\Example`, false},
		{`HKEY_CURRENT_USER\Software`, true},
		{`HKEY_CURRENT_USER\Control Panel\Desktop`, true},
		{`HKEY_USERS\.Default\Control Panel`, true},
	}
	for _, c := range cases {
		r := &Report{Reg: []Reg{{Key: c.key, Type: "sz"}}}
		DropVolatile(r)
		if dropped := len(r.Reg) == 0; dropped != c.drop {
			t.Errorf("%s: dropped=%v want %v", c.key, dropped, c.drop)
		}
	}
}

func TestPlaceholders(t *testing.T) {
	r := &Report{
		Reg:      []Reg{{Key: "K", Type: "sz", Value: "ABCD-1234"}, {Key: "K", Name: "d", Type: "dword", Value: int64(5)}},
		INI:      []INI{{"a.ini", "S", "Name", "Alice"}, {"a.ini", "S", "Other", "Alice B"}},
		Shortcut: []Shortcut{{Name: "x", Args: "Alice"}},
	}
	Placeholders(r, map[string]string{"key": "ABCD-1234", "user": "Alice", "also": "Alice", "empty": ""})
	if r.Reg[0].Value != "${key}" || r.Reg[1].Value != int64(5) {
		t.Errorf("reg %+v", r.Reg)
	}
	if r.INI[0].Value != "${also}" || r.INI[1].Value != "Alice B" {
		t.Errorf("ini %+v", r.INI) // "also" sorts before "user"
	}
	if r.Shortcut[0].Args != "${also}" {
		t.Errorf("shortcut %+v", r.Shortcut)
	}
}

func TestRewrite(t *testing.T) {
	r := &Report{
		Reg:      []Reg{{Key: "K", Type: "sz", Value: `C:\Games\Example`}, {Key: "K", Type: "sz", Value: `c:\\games\\example\\data`}},
		INI:      []INI{{"a.ini", "S", "P", "C:/Games/Example/x"}},
		Shortcut: []Shortcut{{Name: "x", Target: `C:\GAMES\EXAMPLE\g.exe`, Workdir: `C:\Games\Example`}},
	}
	Rewrite(r, `C:\Games\Example`)
	want := []any{"${root}", `${root}\\data`}
	for i, w := range want {
		if r.Reg[i].Value != w {
			t.Errorf("reg[%d] = %v want %v", i, r.Reg[i].Value, w)
		}
	}
	if r.INI[0].Value != "${root}/x" {
		t.Errorf("ini %q", r.INI[0].Value)
	}
	if r.Shortcut[0].Target != `${root}\g.exe` || r.Shortcut[0].Workdir != "${root}" {
		t.Errorf("shortcut %+v", r.Shortcut[0])
	}
	Rewrite(r, "") // no-op, must not panic
}
