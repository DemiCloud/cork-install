// SPDX-License-Identifier: LGPL-2.1-or-later

package msi

import (
	"os"
	"testing"
)

// MSI_FILE points at a real Setup.msi; the test is skipped without it.
func TestDump(t *testing.T) {
	p := os.Getenv("MSI_FILE")
	if p == "" {
		t.Skip("MSI_FILE not set")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	db, err := Open(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Directory", "Registry", "IniFile", "Shortcut", "Property"} {
		tb := db.Tables[name]
		if tb == nil {
			t.Logf("%s: absent", name)
			continue
		}
		t.Logf("%s %v (%d rows)", name, tb.Cols, len(tb.Rows))
		for i, r := range tb.Rows {
			if i >= 12 {
				break
			}
			t.Logf("  %q", r)
		}
	}
}
