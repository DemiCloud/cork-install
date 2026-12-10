// SPDX-License-Identifier: LGPL-2.1-or-later

package manifest

import (
	"strings"
	"testing"
)

// FuzzParse checks that hostile input never panics Parse or Validate.
func FuzzParse(f *testing.F) {
	f.Add("schema_version = 1\n")
	f.Add("schema_version = 1\n[[reg]]\nkey = 'HKEY_LOCAL_MACHINE\\A'\nname = 'x'\ntype = 'dword'\nvalue = 7\n")
	f.Add("schema_version = 1\n[[reg]]\ntype = 'multi_string'\nvalue = [1, 'a', [2]]\n")
	f.Add("\x00\xff[[[")
	f.Fuzz(func(t *testing.T, s string) {
		m, err := Parse(strings.NewReader(s))
		if err != nil {
			return
		}
		_ = m.Validate()
	})
}
