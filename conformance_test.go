// SPDX-License-Identifier: LGPL-2.1-or-later

package install

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
