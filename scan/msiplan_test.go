// SPDX-License-Identifier: LGPL-2.1-or-later

package scan

import "testing"

func TestDirName(t *testing.T) {
	for in, want := range map[string]string{
		"SOURCEDIR": "SOURCEDIR", ".:System": "", "CDROOT|CD ROOT": "CD ROOT",
		".:Applicat|Application Data": "", "movies": "movies",
	} {
		if got := dirName(in); got != want {
			t.Errorf("dirName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDirPath(t *testing.T) {
	tb := &msiTables{dirs: map[string][2]string{
		"TARGETDIR":     {"", ""},
		"INSTALLDIR1":   {"TARGETDIR", "Sierra"},
		"INSTALLDIR":    {"INSTALLDIR1", "Arcanum"},
		"Modules1":      {"INSTALLDIR", "modules"},
		"Sub":           {"Modules1", "sub"},
		"WindowsFolder": {"TARGETDIR", ""},
		"Loop":          {"Loop", "x"},
	}}
	if p, ok := tb.dirPath("Sub"); !ok || p != "modules/sub" {
		t.Errorf("Sub = %q %v", p, ok)
	}
	if p, ok := tb.dirPath("INSTALLDIR"); !ok || p != "" {
		t.Errorf("INSTALLDIR = %q %v", p, ok)
	}
	for _, id := range []string{"WindowsFolder", "Loop", "missing"} {
		if _, ok := tb.dirPath(id); ok {
			t.Errorf("%s should be outside INSTALLDIR", id)
		}
	}
}

func TestRegValue(t *testing.T) {
	cases := []struct {
		in  string
		typ string
		val any
		ok  bool
	}{
		{"plain", "string", "plain", true},
		{"#42", "dword", int64(42), true},
		{"#x0aFF", "binary", "0aff", true},
		{"#x0aF", "binary", "0af", false},
		{"#%%PATH%", "expand_string", "%PATH%", true},
		{"##lit", "string", "#lit", true},
	}
	for _, c := range cases {
		typ, val, ok := regValue(c.in)
		if typ != c.typ || val != c.val || ok != c.ok {
			t.Errorf("regValue(%q) = %s %v %v", c.in, typ, val, ok)
		}
	}
}

func TestExpand(t *testing.T) {
	tb := &msiTables{files: map[string]string{"k": "a/b.exe"}, props: map[string]string{"P": "v"}}
	if s, ok := tb.expand(`[INSTALLDIR]x[P][#k]`); !ok || s != `C:\game\xvC:\game\a\b.exe` {
		t.Errorf("expand = %q %v", s, ok)
	}
	if _, ok := tb.expand("[Nope]"); ok {
		t.Error("unknown property should fail")
	}
	if got := escapeDollar("a$b"); got != "a$$b" {
		t.Errorf("escapeDollar = %q", got)
	}
}
