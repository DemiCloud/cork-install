// SPDX-License-Identifier: LGPL-2.1-or-later

package manifest

import (
	"reflect"
	"strings"
	"testing"
)

const hex0 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func TestRefs(t *testing.T) {
	ok := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"plain", nil},
		{"${a}", []string{"a"}},
		{"x${a}y${b_2}z${a}", []string{"a", "b_2", "a"}},
		{"$$", nil},
		{"$${a}", nil},
		{"$$${a}", []string{"a"}},
	}
	for _, tt := range ok {
		got, err := Refs(tt.in)
		if err != nil || !reflect.DeepEqual(got, tt.want) {
			t.Errorf("Refs(%q) = %v, %v; want %v", tt.in, got, err, tt.want)
		}
	}
	for _, in := range []string{"$", "a$", "$x", "$5", "${", "${a", "${}", "${1a}", "${a-b}", "${a b}", "$ {a}"} {
		if _, err := Refs(in); err == nil {
			t.Errorf("Refs(%q) succeeded, want error", in)
		}
	}
}

func TestExpand(t *testing.T) {
	vals := map[string]string{"a": "AA", "d": "$${a}"}
	ok := []struct{ in, want string }{
		{"", ""},
		{"x", "x"},
		{"${a}", "AA"},
		{"1${a}2${a}3", "1AA2AA3"},
		{"$$", "$"},
		{"$${a}", "${a}"},
		{"${d}", "$${a}"}, // substituted text is not scanned again
	}
	for _, tt := range ok {
		got, err := Expand(tt.in, vals)
		if err != nil || got != tt.want {
			t.Errorf("Expand(%q) = %q, %v; want %q", tt.in, got, err, tt.want)
		}
	}
	if _, err := Expand("${nope}", vals); err == nil || !strings.Contains(err.Error(), "nope") {
		t.Errorf("missing value: got %v", err)
	}
	if _, err := Expand("a$", vals); err == nil {
		t.Error("stray $ accepted")
	}
}

const validBase = `schema_version = 1

[[media]]
disc = 1
label = "DISC1"
identity = "sha256:` + hex0 + `"

[source]
extractor = "loose"
archive = "."

[[file]]
media = 1
from = "game.exe"
size = 100
sha256 = "` + hex0 + `"
to = "game.exe"
`

func regStr(key, name, val string) string {
	return "\n[[reg]]\nkey = '" + key + "'\nname = '" + name + "'\ntype = 'string'\nvalue = " + val + "\n"
}

func ph(name string) string {
	return "\n[placeholder." + name + "]\ndescription = \"d\"\ndefault = \"x\"\n"
}

func iniWith(file, section, key, value string) string {
	return "\n[[ini]]\nfile = \"" + file + "\"\nsection = \"" + section + "\"\nkey = \"" + key + "\"\nvalue = \"" + value + "\"\n"
}

func shortcut(name, target, extra string) string {
	return "\n[[shortcut]]\nname = \"" + name + "\"\ntarget = \"" + target + "\"\n" + extra
}

func fileEntry(extra string) string {
	return "\n[[file]]\nmedia = 1\nfrom = \"b.exe\"\nsize = 1\nsha256 = \"" + hex0 + "\"\nto = \"b.exe\"\n" + extra
}

func dirEntry(to string, extra ...string) string {
	return "\n[[dir]]\nto = \"" + to + "\"\n" + strings.Join(extra, "")
}

const K = `HKEY_CURRENT_USER\K`

// TestValidateRules appends a fragment to validBase and checks the result
// parses, or fails with the given substring.
func TestValidateRules(t *testing.T) {
	tests := []struct {
		name    string
		extra   string
		wantErr string // empty: must parse
	}{
		// placeholders
		{"ph ok", regStr(K, "p", `'${a}$$b'`) + ph("a"), ""},
		{"ph in ini value", iniWith("g.ini", "S", "k", "${a}") + ph("a"), ""},
		{"ph in multi_string", "\n[[reg]]\nkey = '" + K + "'\nname = 'm'\ntype = 'multi_string'\nvalue = ['${a}']\n" + ph("a"), ""},
		{"ph undeclared", regStr(K, "p", `'${nope}'`), "nope"},
		{"ph unused", ph("a"), "never used"},
		{"ph stray dollar", regStr(K, "p", `'cost$5'`), "'$'"},
		{"ph unterminated", regStr(K, "p", `'${a'`), "unterminated"},
		{"ph bad name", regStr(K, "p", `'${1a}'`), "name"},
		{"ph in reg key", regStr(`HKEY_CURRENT_USER\${a}`, "p", "'1'") + ph("a"), "not allowed here"},
		{"ph in reg name", regStr(K, "${a}", "'1'") + ph("a"), "not allowed here"},
		{"ph declared bad name", ph("1a"), "name"},
		{"ph in file to", fileEntry("") + strings.Replace(fileEntry(""), `to = "b.exe"`, `to = "${a}"`, 1) + ph("a"), "not allowed here"},
		{"ph in shortcut target", shortcut("a", "${a}", "") + ph("a"), "not allowed here"},
		{"ph in shortcut args", shortcut("a", "game.exe", "args = \"${a}\"\n") + ph("a"), ""},

		// directories
		{"dir ok", dirEntry("game/SCRATCH"), ""},
		{"dir with file inside ok", fileEntry("") + dirEntry("b.exe.d"), ""},
		{"dir bad path", dirEntry("../x"), "dir[0].to"},
		{"dir empty", dirEntry(""), "dir[0].to"},
		{"dir duplicate", dirEntry("a/B") + dirEntry("A/b"), "collides"},
		{"dir is a file", fileEntry("") + dirEntry("B.EXE"), "inside or is the file"},
		{"dir inside a file", fileEntry("") + dirEntry("b.exe/x"), "inside or is the file"},
		{"dir undeclared component", dirEntry("x", "component = \"nope\"\n"), "undeclared component"},
		{"ph in dir", dirEntry("${a}") + ph("a"), "not allowed here"},

		// default value must be a string
		{"default string ok", regStr(K, "@", "'d'"), ""},
		{"default binary", "\n[[reg]]\nkey = '" + K + "'\nname = '@'\ntype = 'binary'\nvalue = 'aa'\n", "default value must be type string"},
		{"default dword empty name", "\n[[reg]]\nkey = '" + K + "'\nname = ''\ntype = 'dword'\nvalue = 1\n", "default value must be type string"},
		{"default multi_string", "\n[[reg]]\nkey = '" + K + "'\nname = '@'\ntype = 'multi_string'\nvalue = []\n", "default value must be type string"},
		{"named binary ok", "\n[[reg]]\nkey = '" + K + "'\nname = 'b'\ntype = 'binary'\nvalue = 'aa'\n", ""},

		// ini
		{"ini ok", iniWith("g.ini", "S", "k", "v"), ""},
		{"ini bad path", iniWith("../g.ini", "S", "k", "v"), "ini[0]"},
		{"ini empty section", iniWith("g.ini", "", "k", "v"), "section"},
		{"ini bracket section", iniWith("g.ini", "S]", "k", "v"), "section"},
		{"ini section space", iniWith("g.ini", "S ", "k", "v"), "section"},
		{"ini empty key", iniWith("g.ini", "S", "", "v"), "key"},
		{"ini key equals", iniWith("g.ini", "S", "k=1", "v"), "key"},
		{"ini key comment", iniWith("g.ini", "S", ";k", "v"), "key"},
		{"ini key bracket", iniWith("g.ini", "S", "[k", "v"), "key"},
		{"ini key space", iniWith("g.ini", "S", " k", "v"), "key"},
		{"ini value newline", iniWith("g.ini", "S", "k", `a\nb`), "value"},
		{"ini under a file", iniWith("game.exe/x.ini", "S", "k", "v"), "is also a directory"},

		// shortcut
		{"shortcut ok", shortcut("Game", "game.exe", "workdir = \"bin\"\n"), ""},
		{"shortcut workdir dot", shortcut("a", "game.exe", "workdir = \".\"\n"), ""},
		{"shortcut workdir dot-slash", shortcut("a", "game.exe", "workdir = \"./bin\"\n"), "shortcut[0].workdir"},
		{"shortcut name slash", shortcut("a/b", "game.exe", ""), "shortcut[0].name"},
		{"shortcut name backslash", shortcut(`a\\b`, "game.exe", ""), "shortcut[0].name"},
		{"shortcut name colon", shortcut("a:b", "game.exe", ""), "shortcut[0].name"},
		{"shortcut bad target", shortcut("a", "../x", ""), "shortcut[0].target"},
		{"shortcut bad workdir", shortcut("a", "game.exe", "workdir = \"/x\"\n"), "shortcut[0].workdir"},

		// skip
		{"skip ok", "\n[[skip]]\nname = \"thing.dll\"\n", ""},
		{"skip path", "\n[[skip]]\nname = \"a/b.dll\"\n", "skip"},
		{"skip backslash", "\n[[skip]]\nname = \"a\\\\b.dll\"\n", "skip"},
		{"skip empty", "\n[[skip]]\nname = \"\"\n", "skip"},

		// component, from
		{"component dup", "\n[[component]]\nname = \"a\"\n\n[[component]]\nname = \"a\"\n", "duplicates name"},
		{"component empty", "\n[[component]]\nname = \"\"\n", "cannot be empty"},
		{"component undeclared", fileEntry("component = \"ghost\"\n"), "undeclared component"},
		{"component declared", "\n[[component]]\nname = \"c\"\n" + fileEntry("component = \"c\"\n"), ""},
		{"from dotdot", strings.Replace(fileEntry(""), `from = "b.exe"`, `from = "../b.exe"`, 1), "from"},

		// meta, output
		{"meta ok", "\n[meta]\ntitle = \"T\"\nstart = \"game.exe\"\nnote = [1, 2]\n", ""},
		{"meta title type", "\n[meta]\ntitle = 5\n", "meta.title"},
		{"meta start type", "\n[meta]\nstart = 5\n", "meta.start"},
		{"meta start path", "\n[meta]\nstart = \"../x\"\n", "meta.start"},
		{"output hash bad", "\n[output]\nhash = \"sha256:abc\"\n", "output"},
		{"output hash ok", "\n[output]\nhash = \"sha256:" + hex0 + "\"\n", ""},

		// strict keys
		{"unknown top key", "\nfrobnicate = 1\n", "unknown field"},
		{"unknown ini key", iniWith("a.ini", "S", "k", "v") + "bogus = 1\n", "unknown field"},
		{"unknown placeholder key", ph("a") + "bogus = 1\n" + regStr(K, "p", `'${a}'`), "unknown field"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(validBase + tt.extra))
			check(t, err, tt.wantErr)
		})
	}
}

// TestValidateReplace covers rules that change validBase itself.
func TestValidateReplace(t *testing.T) {
	rep := func(old, new string) string { return strings.Replace(validBase, old, new, 1) }
	top := func(line string) string { return rep("schema_version = 1\n", "schema_version = 1\n"+line+"\n") }
	id := "sha256:" + hex0
	tests := []struct {
		name    string
		src     string
		wantErr string
	}{
		{"ph in file from", rep(`from = "game.exe"`, `from = "${a}"`) + ph("a"), "not allowed here"},
		{"cleanup ok", top(`cleanup = ["GAME.EXE"]`), ""},
		{"cleanup unwritten", top(`cleanup = ["other.tmp"]`), "cleanup"},
		{"cleanup bad path", top(`cleanup = ["../x"]`), "cleanup"},
		{"identity short", rep(id, "abc"), "identity"},
		{"identity no prefix", rep(id, hex0), "identity"},
		{"identity uppercase", rep(id, "sha256:"+strings.ToUpper(hex0)), "identity"},
		{"identity 63 digits", rep(id, id[:len(id)-1]), "identity"},
		{"cab needs archive", strings.Replace(rep(`"loose"`, `"cab"`), `archive = "."`, `archive = ""`, 1), "archive"},
		{"cab with archive", strings.Replace(rep(`"loose"`, `"cab"`), `archive = "."`, `archive = "data1.cab"`, 1), ""},
		{"loose empty archive", rep(`archive = "."`, `archive = ""`), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tt.src))
			check(t, err, tt.wantErr)
		})
	}
}

func check(t *testing.T, err error, want string) {
	t.Helper()
	switch {
	case want == "" && err != nil:
		t.Fatalf("unexpected error: %v", err)
	case want != "" && err == nil:
		t.Fatalf("want error containing %q, got none", want)
	case want != "" && !strings.Contains(err.Error(), want):
		t.Fatalf("error %q lacks %q", err, want)
	}
}
