// SPDX-License-Identifier: LGPL-2.1-or-later

// Package merge joins a scan draft (disc files, hashes) with a recording
// report (installed paths, registry, INI, shortcuts) into a manifest
// (cork docs/record.md, "Merge with scan").
package merge

import (
	"fmt"
	"path"
	"strings"

	"github.com/DemiCloud/cork-install/manifest"
	"github.com/DemiCloud/cork-install/record"
)

// GameDir is the output directory the start program must lie under.
const GameDir = "game/"

// Result is the merged manifest plus what could not be mapped.
type Result struct {
	Manifest *manifest.Manifest
	// Unmatched lists installed paths whose SHA-256 is on no disc file: the
	// installer compressed or generated them.
	Unmatched []string
}

var regTypes = map[string]string{
	"sz": "string", "dword": "dword", "binary": "binary",
	"multi_sz": "multi_string", "expand_sz": "expand_string",
}

// Merge builds the manifest. It does not modify its arguments.
func Merge(scan *manifest.Manifest, rep *record.Report) (*Result, error) {
	m := *scan
	m.File, m.Reg, m.INI, m.Shortcut = nil, nil, nil, nil
	m.Meta = map[string]any{}
	for k, v := range scan.Meta {
		m.Meta[k] = v
	}

	bySum := map[string][]manifest.File{}
	for _, f := range scan.File {
		bySum[f.SHA256] = append(bySum[f.SHA256], f)
	}
	res := &Result{}
	for _, rf := range rep.File {
		cands := bySum[rf.SHA256]
		if len(cands) == 0 {
			res.Unmatched = append(res.Unmatched, rf.Path)
			continue
		}
		pick := cands[0]
		for _, c := range cands {
			if strings.EqualFold(path.Base(c.From), path.Base(rf.Path)) {
				pick = c
				break
			}
		}
		pick.To = rf.Path
		m.File = append(m.File, pick)
	}

	// Report entries replace scan ones with the same identity.
	regID := func(key, name string) string { return manifest.Fold(key) + "\x00" + manifest.Fold(name) }
	taken := map[string]bool{}
	for _, g := range rep.Reg {
		t, ok := regTypes[g.Type]
		if !ok {
			return nil, fmt.Errorf("reg %s: unknown type %q", g.Key, g.Type)
		}
		taken[regID(g.Key, g.Name)] = true
		m.Reg = append(m.Reg, manifest.Reg{Key: g.Key, Name: g.Name, Type: t, Value: g.Value})
	}
	for _, g := range scan.Reg {
		if !taken[regID(g.Key, g.Name)] {
			m.Reg = append(m.Reg, g)
		}
	}
	iniID := func(f, s, k string) string {
		return manifest.Fold(f) + "\x00" + manifest.Fold(s) + "\x00" + manifest.Fold(k)
	}
	iniTaken := map[string]bool{}
	for _, n := range rep.INI {
		iniTaken[iniID(n.File, n.Section, n.Key)] = true
		m.INI = append(m.INI, manifest.INI{File: n.File, Section: n.Section, Key: n.Key, Value: n.Value})
	}
	for _, n := range scan.INI {
		if !iniTaken[iniID(n.File, n.Section, n.Key)] {
			m.INI = append(m.INI, n)
		}
	}
	scTaken := map[string]bool{}
	for _, s := range rep.Shortcut {
		scTaken[manifest.Fold(s.Name)] = true
		m.Shortcut = append(m.Shortcut, manifest.Shortcut{Name: s.Name, Target: s.Target, Args: s.Args, Workdir: s.Workdir})
	}
	for _, s := range scan.Shortcut {
		if !scTaken[manifest.Fold(s.Name)] {
			m.Shortcut = append(m.Shortcut, s)
		}
	}

	for _, s := range rep.Shortcut {
		if strings.HasPrefix(manifest.Fold(s.Target), GameDir) {
			m.Meta["start"] = s.Target
			break
		}
	}
	if len(m.Meta) == 0 {
		m.Meta = nil
	}

	// Values may carry ${name}; declare each so the validator accepts it.
	// The user fills in description and default.
	if names := placeholderNames(&m); len(names) > 0 {
		ph := map[string]manifest.Placeholder{}
		for k, v := range m.Placeholder {
			ph[k] = v
		}
		for _, n := range names {
			if _, ok := ph[n]; !ok {
				ph[n] = manifest.Placeholder{}
			}
		}
		m.Placeholder = ph
	}

	if err := m.Validate(); err != nil {
		return nil, fmt.Errorf("merged manifest invalid: %w", err)
	}
	res.Manifest = &m
	return res, nil
}

// placeholderNames lists the ${name} references in data values.
func placeholderNames(m *manifest.Manifest) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		names, err := manifest.Refs(s)
		if err != nil {
			return
		}
		for _, n := range names {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	for _, g := range m.Reg {
		switch v := g.Value.(type) {
		case string:
			if g.Type != "binary" {
				add(v)
			}
		case []any:
			for _, e := range v {
				if s, ok := e.(string); ok {
					add(s)
				}
			}
		}
	}
	for _, n := range m.INI {
		add(n.Value)
	}
	for _, s := range m.Shortcut {
		add(s.Args)
	}
	return out
}
