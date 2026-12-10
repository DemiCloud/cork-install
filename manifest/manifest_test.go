// SPDX-License-Identifier: LGPL-2.1-or-later

package manifest

import (
	"strings"
	"testing"
)

func TestParseValidMinimal(t *testing.T) {
	tomlData := `
schema_version = 1

[[media]]
disc = 1
label = "DISC1"
identity = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

[source]
extractor = "loose"
archive = "."

[[file]]
component = ""
media = 1
from = "game.exe"
size = 100
sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
to = "game.exe"
`
	m, err := Parse(strings.NewReader(tomlData))
	if err != nil {
		t.Fatalf("unexpected error parsing valid manifest: %v", err)
	}
	if m.SchemaVersion != 1 {
		t.Errorf("expected schema_version 1, got %d", m.SchemaVersion)
	}
}

func TestParseInvalidCases(t *testing.T) {
	baseValid := `
schema_version = 1

[[media]]
disc = 1
label = "DISC1"
identity = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

[source]
extractor = "loose"
archive = "."

[[file]]
media = 1
from = "game.exe"
size = 100
sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
to = "game.exe"
`

	tests := []struct {
		name    string
		modify  string
		wantErr string
	}{
		{
			name: "bad path with ..",
			modify: `
[[file]]
media = 1
from = "game.exe"
size = 100
sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
to = "../x.exe"
`,
			wantErr: "invalid path element",
		},
		{
			name: "absolute path",
			modify: `
[[file]]
media = 1
from = "game.exe"
size = 100
sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
to = "/x.exe"
`,
			wantErr: "leading slash",
		},
		{
			name: "drive letter",
			modify: `
[[file]]
media = 1
from = "game.exe"
size = 100
sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
to = "C:x.exe"
`,
			wantErr: "drive letter",
		},
		{
			name: "device name",
			modify: `
[[file]]
media = 1
from = "game.exe"
size = 100
sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
to = "dir/NUL.txt"
`,
			wantErr: "Windows device name",
		},
		{
			name: "case-fold collision",
			modify: `
[[file]]
media = 1
from = "game.exe"
size = 100
sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
to = "a.TXT"

[[file]]
media = 1
from = "game.exe"
size = 100
sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
to = "A.txt"
`,
			wantErr: "collides after case folding",
		},
		{
			name: "file is also a directory",
			modify: `
[[file]]
media = 1
from = "game.exe"
size = 100
sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
to = "A"

[[file]]
media = 1
from = "game.exe"
size = 100
sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
to = "a/b.txt"
`,
			wantErr: "is also a directory",
		},
		{
			name: "duplicate registry value",
			modify: `
[[reg]]
key = 'HKEY_CURRENT_USER\K'
name = "X"
type = "string"
value = "1"

[[reg]]
key = 'hkey_current_user\k'
name = "x"
type = "string"
value = "2"
`,
			wantErr: "duplicates an earlier key",
		},
		{
			name: "empty registry key element",
			modify: `
[[reg]]
key = 'HKEY_CURRENT_USER\K\\L'
name = "X"
type = "string"
value = "1"
`,
			wantErr: "empty element",
		},
		{
			name: "missing hash",
			modify: `
[[file]]
media = 1
from = "game.exe"
size = 100
to = "game.exe"
`,
			wantErr: "must have at least one of",
		},
		{
			name: "bad hex length",
			modify: `
[[file]]
media = 1
from = "game.exe"
size = 100
sha256 = "e3b0c442"
to = "game.exe"
`,
			wantErr: "invalid length or format",
		},
		{
			name: "unknown key",
			modify: `
unknown_top_level = true
`,
			wantErr: "unknown field",
		},
		{
			name: "undeclared placeholder",
			modify: `
[[reg]]
key = 'HKEY_LOCAL_MACHINE\SOFTWARE\Test'
name = "Val"
type = "string"
value = "${undeclared}"
`,
			wantErr: "not declared",
		},
		{
			name: "bad registry root",
			modify: `
[[reg]]
key = 'HKEY_INVALID_ROOT\SOFTWARE\Test'
name = "Val"
type = "string"
value = "test"
`,
			wantErr: "invalid root or subkey",
		},
		{
			name: "dword out of range",
			modify: `
[[reg]]
key = 'HKEY_LOCAL_MACHINE\SOFTWARE\Test'
name = "Val"
type = "dword"
value = 5000000000
`,
			wantErr: "dword out of range",
		},
		{
			name: "odd-length binary",
			modify: `
[[reg]]
key = 'HKEY_LOCAL_MACHINE\SOFTWARE\Test'
name = "Val"
type = "binary"
value = "abc"
`,
			wantErr: "even length lowercase hex",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			input := baseValid + "\n" + tc.modify
			_, err := Parse(strings.NewReader(input))
			if err == nil {
				t.Fatalf("expected error for case %q, got nil", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("expected error containing %q, got: %v", tc.wantErr, err)
			}
		})
	}
}

func TestMultipleErrorsReported(t *testing.T) {
	input := `
schema_version = 2

[[media]]
disc = 0
label = "DISC1"
identity = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

[source]
extractor = "unknown"
archive = "."
`
	_, err := Parse(strings.NewReader(input))
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	errStr := err.Error()
	if !strings.Contains(errStr, "schema_version must be 1") {
		t.Errorf("missing schema_version error in: %v", errStr)
	}
	if !strings.Contains(errStr, "disc number 0 must be >= 1") {
		t.Errorf("missing disc number error in: %v", errStr)
	}
	if !strings.Contains(errStr, "invalid source extractor") {
		t.Errorf("missing extractor error in: %v", errStr)
	}
}
