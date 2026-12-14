// SPDX-License-Identifier: LGPL-2.1-or-later

package merge

import (
	"strings"
	"testing"

	"github.com/DemiCloud/cork-install/manifest"
	"github.com/DemiCloud/cork-install/record"
)

const (
	sumA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	sumB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	sumC = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

func scanDraft() *manifest.Manifest {
	return &manifest.Manifest{
		SchemaVersion: 1,
		Media:         []manifest.Media{{Disc: 1, Identity: "sha256:" + sumC}},
		Source:        manifest.Source{Extractor: "loose"},
		File: []manifest.File{
			{Media: 1, From: "DATA/EXAMPLE.EXE", Size: 3, SHA256: sumA, To: "game/DATA/EXAMPLE.EXE"},
			{Media: 1, From: "DATA/PACK.DAT", Size: 4, SHA256: sumB, To: "game/DATA/PACK.DAT"},
		},
	}
}

func TestMerge(t *testing.T) {
	rep := &record.Report{
		Meta: record.Meta{Runs: 2},
		File: []record.File{
			{Path: "game/example.exe", Size: 3, SHA256: sumA},
			{Path: "game/generated.bin", Size: 9, SHA256: sumC},
		},
		Reg: []record.Reg{
			{Key: `HKEY_LOCAL_MACHINE\SOFTWARE\Example`, Name: "Serial", Type: "sz", Value: "${serial}"},
			{Key: `HKEY_LOCAL_MACHINE\SOFTWARE\Example`, Name: "Flags", Type: "dword", Value: int64(3)},
		},
		INI:      []record.INI{{File: "WINDOWS/example.ini", Section: "Game", Key: "Lang", Value: "en"}},
		Shortcut: []record.Shortcut{{Name: "Example", Target: "game/example.exe", Workdir: "game"}},
	}
	res, err := Merge(scanDraft(), rep)
	if err != nil {
		t.Fatal(err)
	}
	m := res.Manifest
	if len(m.File) != 1 || m.File[0].From != "DATA/EXAMPLE.EXE" || m.File[0].To != "game/example.exe" {
		t.Errorf("files: %+v", m.File)
	}
	if len(res.Unmatched) != 1 || res.Unmatched[0] != "game/generated.bin" {
		t.Errorf("unmatched: %v", res.Unmatched)
	}
	if m.Reg[0].Type != "string" || len(m.Reg) != 2 {
		t.Errorf("reg: %+v", m.Reg)
	}
	if _, ok := m.Placeholder["serial"]; !ok {
		t.Errorf("serial placeholder not declared: %v", m.Placeholder)
	}
	if m.Meta["start"] != "game/example.exe" {
		t.Errorf("start: %v", m.Meta)
	}
	if len(scanDraft().File) != 2 {
		t.Error("input modified")
	}
}

func TestMergeSameBaseName(t *testing.T) {
	d := scanDraft()
	d.File = append(d.File, manifest.File{Media: 1, From: "OTHER/COPY.EXE", Size: 3, SHA256: sumA, To: "game/OTHER/COPY.EXE"})
	rep := &record.Report{Meta: record.Meta{Runs: 1}, File: []record.File{{Path: "game/copy.exe", Size: 3, SHA256: sumA}}}
	res, err := Merge(d, rep)
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Manifest.File[0].From; got != "OTHER/COPY.EXE" {
		t.Errorf("from = %q", got)
	}
}

func TestMergeInvalid(t *testing.T) {
	rep := &record.Report{Meta: record.Meta{Runs: 1}, Reg: []record.Reg{{Key: "Nowhere", Name: "x", Type: "sz", Value: "v"}}}
	if _, err := Merge(scanDraft(), rep); err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Errorf("err = %v", err)
	}
	rep = &record.Report{Meta: record.Meta{Runs: 1}, Reg: []record.Reg{{Key: `HKEY_LOCAL_MACHINE\X`, Type: "bogus"}}}
	if _, err := Merge(scanDraft(), rep); err == nil {
		t.Error("unknown type accepted")
	}
}
