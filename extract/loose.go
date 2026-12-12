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

// Loose reads plain files from a directory of an fs.FS. Names match
// case-insensitively (ASCII fold, as on the disc); two entries that fold
// together make a lookup through them an error. Symlinks are refused.
type Loose struct {
	fsys fs.FS
	root string
	dirs map[string]map[string]string // dir -> folded name -> actual ("" = ambiguous)
}

// NewLoose returns a loose extractor rooted at archive ("." or "" for the
// root of fsys). The root is resolved case-insensitively too.
func NewLoose(fsys fs.FS, archive string) (*Loose, error) {
	if fsys == nil {
		return nil, fmt.Errorf("loose: no source filesystem")
	}
	l := &Loose{fsys: fsys, dirs: map[string]map[string]string{}}
	root := strings.Trim(archive, "/")
	if root == "" || root == "." {
		l.root = "."
		return l, nil
	}
	actual, err := l.resolve(".", root)
	if err != nil {
		return nil, fmt.Errorf("loose: archive %q: %w", archive, err)
	}
	l.root = actual
	return l, nil
}

func fold(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ' '
		}
	}
	return string(b)
}

func (l *Loose) listing(dir string) (map[string]string, error) {
	if m, ok := l.dirs[dir]; ok {
		return m, nil
	}
	ents, err := fs.ReadDir(l.fsys, dir)
	if err != nil {
		return nil, err
	}
	m := make(map[string]string, len(ents))
	for _, e := range ents {
		if e.Type()&fs.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s: symlink %q not allowed", dir, e.Name())
		}
		k := fold(e.Name())
		if _, dup := m[k]; dup {
			m[k] = ""
		} else {
			m[k] = e.Name()
		}
	}
	l.dirs[dir] = m
	return m, nil
}

// resolve walks name below dir, matching each element case-insensitively.
func (l *Loose) resolve(dir, name string) (string, error) {
	cur := dir
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("invalid path %q", name)
		}
		m, err := l.listing(cur)
		if err != nil {
			return "", err
		}
		actual, ok := m[fold(part)]
		if !ok {
			return "", fmt.Errorf("%q: %w", name, fs.ErrNotExist)
		}
		if actual == "" {
			return "", fmt.Errorf("%q: ambiguous after case folding", name)
		}
		cur = path.Join(cur, actual)
	}
	return cur, nil
}

func (l *Loose) Open(name string) (io.ReadCloser, error) {
	p, err := l.resolve(l.root, name)
	if err != nil {
		return nil, err
	}
	f, err := l.fsys.Open(p)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		f.Close()
		if err == nil {
			err = fmt.Errorf("%q is not a regular file", name)
		}
		return nil, err
	}
	return f, nil
}

// maxLooseDepth bounds directory nesting in List.
const maxLooseDepth = 64

func (l *Loose) List() ([]Entry, error) {
	var out []Entry
	err := fs.WalkDir(l.fsys, l.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("symlink %q not allowed", p)
		}
		if d.IsDir() {
			// A hostile fs.FS can loop a directory back on an ancestor.
			if strings.Count(p, "/") >= maxLooseDepth {
				return fmt.Errorf("directory %q nested deeper than %d", p, maxLooseDepth)
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		rel := p
		if l.root != "." {
			rel = strings.TrimPrefix(p, l.root+"/")
		}
		out = append(out, Entry{Name: rel, Size: info.Size()})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
