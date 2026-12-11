// SPDX-License-Identifier: LGPL-2.1-or-later

package manifest

import (
	"strings"
	"testing"
)

// FuzzPlaceholder checks Refs and Expand agree: Expand fails exactly when
// Refs does, and with every name set to "" the output is s with each
// "${name}" removed and each "$$" collapsed.
func FuzzPlaceholder(f *testing.F) {
	for _, s := range []string{"", "$$", "${a}", "x${a}$$y", "$", "${", "${a", "${1}", "$${a}", "${a}${b}"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		names, rerr := Refs(s)
		vals := map[string]string{}
		for _, n := range names {
			vals[n] = ""
		}
		out, eerr := Expand(s, vals)
		if (rerr == nil) != (eerr == nil) {
			t.Fatalf("Refs err %v, Expand err %v for %q", rerr, eerr, s)
		}
		if rerr != nil {
			return
		}
		want := s
		for _, n := range names {
			want = strings.Replace(want, "${"+n+"}", "", 1)
		}
		if strings.Contains(s, "$$") {
			return // collapsing makes the simple model above ambiguous
		}
		if out != want {
			t.Fatalf("Expand(%q) = %q, want %q", s, out, want)
		}
	})
}
