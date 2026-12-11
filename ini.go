// SPDX-License-Identifier: LGPL-2.1-or-later

package install

import (
	"strings"

	"github.com/DemiCloud/cork-install/manifest"
)

// applyINI applies set-key operations, in order, to the INI text base (nil
// for a new file). Sections and keys match with ASCII case folding. An
// existing key is edited in place (its spelling kept); a new key is
// appended after the last non-blank line of its section; a new section is
// appended at the end. Lines end CRLF in the result, with no BOM added and
// no blank lines inserted.
func applyINI(base []byte, ops []manifest.INI) []byte {
	var lines []string
	if len(base) > 0 {
		s := strings.ReplaceAll(string(base), "\r\n", "\n")
		s = strings.ReplaceAll(s, "\r", "\n")
		lines = strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	}
	for _, op := range ops {
		lines = setKey(lines, op)
	}
	var sb strings.Builder
	for _, l := range lines {
		sb.WriteString(l)
		sb.WriteString("\r\n")
	}
	return []byte(sb.String())
}

func sectionName(line string) (string, bool) {
	t := strings.TrimSpace(line)
	if len(t) >= 2 && t[0] == '[' && t[len(t)-1] == ']' {
		return t[1 : len(t)-1], true
	}
	return "", false
}

func setKey(lines []string, op manifest.INI) []string {
	want := manifest.Fold(op.Section)
	start := -1
	for i, l := range lines {
		if n, ok := sectionName(l); ok && manifest.Fold(n) == want {
			start = i
			break
		}
	}
	if start < 0 {
		return append(lines, "["+op.Section+"]", op.Key+"="+op.Value)
	}
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		if _, ok := sectionName(lines[i]); ok {
			end = i
			break
		}
	}
	key := manifest.Fold(op.Key)
	last := start
	for i := start + 1; i < end; i++ {
		t := strings.TrimSpace(lines[i])
		if t == "" {
			continue
		}
		last = i
		if t[0] == ';' {
			continue
		}
		if eq := strings.IndexByte(lines[i], '='); eq >= 0 && manifest.Fold(strings.TrimSpace(lines[i][:eq])) == key {
			lines[i] = lines[i][:eq+1] + op.Value
			return lines
		}
	}
	out := append([]string(nil), lines[:last+1]...)
	out = append(out, op.Key+"="+op.Value)
	return append(out, lines[last+1:]...)
}
