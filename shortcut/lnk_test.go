// SPDX-License-Identifier: LGPL-2.1-or-later

package shortcut

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

func u16le(v uint16) []byte { return []byte{byte(v), byte(v >> 8)} }
func u32le(v uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b
}

func str(s string, uni bool) []byte {
	if !uni {
		return append(u16le(uint16(len(s))), s...)
	}
	u := utf16.Encode([]rune(s))
	b := u16le(uint16(len(u)))
	for _, c := range u {
		b = append(b, u16le(c)...)
	}
	return b
}

// linkInfo builds a LinkInfo block with the local base path and suffix.
func linkInfo(base, suffix string) []byte {
	const hdr = 28
	b := make([]byte, hdr)
	copy(b[8:], u32le(1))
	copy(b[16:], u32le(hdr))
	copy(b[24:], u32le(uint32(hdr+len(base)+1)))
	b = append(b, base...)
	b = append(b, 0)
	b = append(b, suffix...)
	b = append(b, 0)
	copy(b, u32le(uint32(len(b))))
	return b
}

type spec struct {
	uni                         bool
	info                        bool
	idList                      []byte
	name, rel, work, args, icon string
	hasName, hasRel, hasWork    bool
	hasArgs, hasIcon            bool
}

func build(s spec) []byte {
	flags := uint32(0)
	if s.uni {
		flags |= flagUnicode
	}
	if s.idList != nil {
		flags |= flagIDList
	}
	if s.info {
		flags |= flagLinkInfo
	}
	for _, p := range []struct {
		on bool
		f  uint32
	}{{s.hasName, flagName}, {s.hasRel, flagRelPath}, {s.hasWork, flagWorkDir}, {s.hasArgs, flagArgs}, {s.hasIcon, flagIcon}} {
		if p.on {
			flags |= p.f
		}
	}
	b := append(u32le(headerSize), clsid...)
	b = append(b, u32le(flags)...)
	b = append(b, make([]byte, headerSize-len(b))...)
	if s.idList != nil {
		b = append(b, u16le(uint16(len(s.idList)))...)
		b = append(b, s.idList...)
	}
	if s.info {
		b = append(b, linkInfo(`C:\GAME`, `\RUN.EXE`)...)
	}
	for _, p := range []struct {
		on bool
		v  string
	}{{s.hasName, s.name}, {s.hasRel, s.rel}, {s.hasWork, s.work}, {s.hasArgs, s.args}, {s.hasIcon, s.icon}} {
		if p.on {
			b = append(b, str(p.v, s.uni)...)
		}
	}
	return b
}

func TestParse(t *testing.T) {
	for _, uni := range []bool{false, true} {
		for _, info := range []bool{false, true} {
			s := spec{uni: uni, info: info, idList: []byte{1, 2, 3},
				name: "Example Game", hasName: true,
				rel: `..\GAME\RUN.EXE`, hasRel: true,
				work: `C:\GAME`, hasWork: true,
				args: "-fast", hasArgs: true,
				icon: "run.ico", hasIcon: true}
			l, err := Parse(build(s))
			if err != nil {
				t.Fatalf("uni=%v info=%v: %v", uni, info, err)
			}
			want := Link{Args: "-fast", WorkDir: `C:\GAME`, RelPath: `..\GAME\RUN.EXE`}
			if info {
				want.Target = `C:\GAME\RUN.EXE`
			}
			if *l != want {
				t.Errorf("uni=%v info=%v: got %+v, want %+v", uni, info, *l, want)
			}
		}
	}
}

func TestParseOptionalOnly(t *testing.T) {
	l, err := Parse(build(spec{hasArgs: true, args: "x"}))
	if err != nil || l.Args != "x" || l.RelPath != "" {
		t.Fatalf("got %+v, %v", l, err)
	}
}

func TestParseRejects(t *testing.T) {
	good := build(spec{uni: true, info: true, idList: []byte{9}, hasName: true, name: "n",
		hasRel: true, rel: "r", hasWork: true, work: "w", hasArgs: true, args: "a", hasIcon: true, icon: "i"})
	if _, err := Parse(good); err != nil {
		t.Fatal(err)
	}
	for n := 0; n < len(good); n++ {
		if _, err := Parse(good[:n]); err == nil && n < len(good) {
			// A prefix may only parse when it ends exactly after the last
			// string a flag asks for, which none of these prefixes do.
			t.Errorf("prefix of %d bytes parsed", n)
		}
	}
	bad := append([]byte(nil), good...)
	bad[4] ^= 0xFF
	if _, err := Parse(bad); err == nil {
		t.Error("bad CLSID parsed")
	}
	bad = append([]byte(nil), good...)
	bad[0] = 0x50
	if _, err := Parse(bad); err == nil {
		t.Error("bad header size parsed")
	}
	// LinkInfo offsets pointing outside the block.
	bad = build(spec{info: true})
	li := headerSize
	copy(bad[li+16:], u32le(0xFFFFFFF0))
	if _, err := Parse(bad); err == nil {
		t.Error("wild LocalBasePath offset parsed")
	}
	// String count larger than the data.
	bad = build(spec{hasArgs: true, args: "ab"})
	copy(bad[headerSize:], u16le(0xFFFF))
	if _, err := Parse(bad); err == nil {
		t.Error("oversized string count parsed")
	}
}
