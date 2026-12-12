// SPDX-License-Identifier: LGPL-2.1-or-later

package install

import (
	"bytes"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/DemiCloud/cork-install/manifest"
	"github.com/DemiCloud/cork-install/regedit"
)

var update = flag.Bool("update", false, "rewrite expected/INSTALL.REG of vectors")

// TestConformance runs every vector in testdata/conformance. A vector is a
// directory with manifest.toml and either ERROR (each line a substring the
// error text must contain) or, when the manifest has registry entries,
// expected/INSTALL.REG.
func TestConformance(t *testing.T) {
	dirs, err := filepath.Glob("testdata/conformance/*/manifest.toml")
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no vectors found: %v", err)
	}
	for _, mf := range dirs {
		dir := filepath.Dir(mf)
		t.Run(filepath.Base(dir), func(t *testing.T) {
			data, err := os.ReadFile(mf)
			if err != nil {
				t.Fatal(err)
			}
			m, perr := manifest.Parse(bytes.NewReader(data))
			if want, err := os.ReadFile(filepath.Join(dir, "ERROR")); err == nil {
				if perr == nil && hasSource(dir) {
					_, _, perr = replayVector(t, dir, m)
				}
				if perr == nil {
					t.Fatal("expected an error, got none")
				}
				for _, sub := range strings.Split(strings.TrimSpace(string(want)), "\n") {
					if !strings.Contains(perr.Error(), sub) {
						t.Errorf("error %q lacks %q", perr, sub)
					}
				}
				return
			}
			if perr != nil {
				t.Fatalf("unexpected error: %v", perr)
			}
			if hasSource(dir) {
				checkReplay(t, dir, m)
				return
			}
			if len(m.Reg) == 0 {
				return
			}
			defaults := map[string]string{}
			for k, p := range m.Placeholder {
				defaults[k] = p.Default
			}
			regs := append([]manifest.Reg(nil), m.Reg...)
			for i := range regs {
				switch v := regs[i].Value.(type) {
				case string:
					if regs[i].Type == "binary" {
						continue
					}
					s, err := manifest.Expand(v, defaults)
					if err != nil {
						t.Fatal(err)
					}
					regs[i].Value = s
				case []any:
					out := make([]any, len(v))
					for j, it := range v {
						s, err := manifest.Expand(it.(string), defaults)
						if err != nil {
							t.Fatal(err)
						}
						out[j] = s
					}
					regs[i].Value = out
				}
			}
			var got bytes.Buffer
			if err := regedit.Write(&got, regs); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "expected", "INSTALL.REG")
			if *update {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, got.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.Bytes(), want) {
				t.Errorf("INSTALL.REG differs\ngot  %q\nwant %q", got.Bytes(), want)
			}
		})
	}
}

// hasSource reports whether a vector has disc 1's files: a source/ folder,
// or source.list for names that differ only by case, which a Go module zip
// and case-insensitive checkouts cannot hold as files.
func hasSource(dir string) bool {
	if st, err := os.Stat(filepath.Join(dir, "source")); err == nil && st.IsDir() {
		return true
	}
	_, err := os.Stat(filepath.Join(dir, "source.list"))
	return err == nil
}

// vectorSource returns disc 1's files: source/, or source.list's lines, each
// a path and a quoted Go string of its content.
func vectorSource(t *testing.T, dir string) fs.FS {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "source.list"))
	if err != nil {
		return os.DirFS(filepath.Join(dir, "source"))
	}
	files := fstest.MapFS{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		name, quoted, ok := strings.Cut(line, " ")
		content, err := strconv.Unquote(quoted)
		if !ok || err != nil {
			t.Fatalf("%s/source.list: bad line %q", dir, line)
		}
		files[name] = &fstest.MapFile{Data: []byte(content)}
	}
	return files
}

func replayVector(t *testing.T, dir string, m *manifest.Manifest) (*Result, *MemWriter, error) {
	t.Helper()
	w := &MemWriter{}
	res, err := Replay(m, Options{Discs: []fs.FS{vectorSource(t, dir)}}, w)
	return res, w, err
}

// checkReplay replays a vector that has source/ and compares the written
// tree with expected/ (path case included) and the hash with HASH.
func checkReplay(t *testing.T, dir string, m *manifest.Manifest) {
	t.Helper()
	res, w, err := replayVector(t, dir, m)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]byte{}
	exp := filepath.Join(dir, "expected")
	err = filepath.WalkDir(exp, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		rel, _ := filepath.Rel(exp, p)
		want[filepath.ToSlash(rel)] = b
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for p, b := range want {
		got, ok := w.Files[p]
		if !ok {
			t.Errorf("missing output %s", p)
		} else if !bytes.Equal(got, b) {
			t.Errorf("%s differs\ngot  %q\nwant %q", p, got, b)
		}
	}
	for p := range w.Files {
		if _, ok := want[p]; !ok {
			t.Errorf("unexpected output %s", p)
		}
	}
	hash, err := os.ReadFile(filepath.Join(dir, "HASH"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Hash != strings.TrimSpace(string(hash)) {
		t.Errorf("hash %s, want %s", res.Hash, strings.TrimSpace(string(hash)))
	}
}
