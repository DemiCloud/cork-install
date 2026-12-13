// SPDX-License-Identifier: LGPL-2.1-or-later

package extract

import (
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"
)

// CabSet presents several independent cabinets (Setup1.cab, Setup2.cab, ...)
// as one source. It is selected by a glob in the manifest's archive, matched
// ASCII case-insensitively against the names in the pattern's directory.
// Folders that continue from one cabinet into the next are decoded as one
// stream, provided every cabinet of the chain is in the set.
type CabSet struct {
	cabs   []*Cab
	byCab  map[string]*Cab // folded file name -> cabinet
	byName map[string]int  // folded name -> index into cabs, -1 if in several
}

// NewCabSet opens archive as a single cabinet, or as a set when it contains
// a glob character (* ? [).
func NewCabSet(fsys fs.FS, archive string) (Extractor, error) {
	if !strings.ContainsAny(archive, "*?[") {
		return NewCab(fsys, archive)
	}
	if fsys == nil {
		return nil, fmt.Errorf("cab: no source filesystem")
	}
	archive = strings.ReplaceAll(strings.TrimPrefix(archive, "/"), "\\", "/")
	dir, pat := ".", archive
	if i := strings.LastIndexByte(archive, '/'); i >= 0 {
		dir, pat = archive[:i], archive[i+1:]
	}
	pat = fold(pat)
	ents, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("cab: %w", err)
	}
	var names []string
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		ok, err := path.Match(pat, fold(e.Name()))
		if err != nil {
			return nil, fmt.Errorf("cab: %w", err)
		}
		if ok {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("cab: no cabinet matches %q", archive)
	}
	sort.Strings(names)
	cs := &CabSet{byName: map[string]int{}, byCab: map[string]*Cab{}}
	for i, n := range names {
		c, err := newCabIn(fsys, path.Join(dir, n))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		c.link = cs
		cs.byCab[fold(n)] = c
		cs.cabs = append(cs.cabs, c)
		for k, j := range c.byName {
			if _, dup := cs.byName[k]; dup || j < 0 {
				cs.byName[k] = -1
			} else {
				cs.byName[k] = i
			}
		}
	}
	return cs, nil
}

// List returns the files of every cabinet sorted by name. A name present in
// several cabinets is an error.
func (cs *CabSet) List() ([]Entry, error) {
	var out []Entry
	for _, c := range cs.cabs {
		es, _ := c.List()
		out = append(out, es...)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	for _, e := range out {
		if cs.byName[fold(e.Name)] < 0 {
			return nil, fmt.Errorf("cab: %q appears in several cabinets", e.Name)
		}
	}
	return out, nil
}

// Open returns the named file (ASCII case-insensitive).
func (cs *CabSet) Open(name string) (io.ReadCloser, error) {
	i, ok := cs.byName[fold(strings.TrimLeft(strings.ReplaceAll(name, "\\", "/"), "/"))]
	if !ok {
		return nil, fs.ErrNotExist
	}
	if i < 0 {
		return nil, fmt.Errorf("cab: %q appears in several cabinets", name)
	}
	return cs.cabs[i].Open(name)
}
