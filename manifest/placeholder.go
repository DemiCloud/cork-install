// SPDX-License-Identifier: LGPL-2.1-or-later

package manifest

import (
	"fmt"
	"strings"
)

// Refs returns the placeholder names used in s, in order of appearance.
// `${name}` is a reference, `$$` is a literal `$`; any other `$` is an
// error.
func Refs(s string) ([]string, error) {
	var names []string
	err := scan(s, func(name string) { names = append(names, name) })
	return names, err
}

// Expand replaces each `${name}` in s with vals[name] and each `$$` with
// `$`. A name missing from vals is an error. Substituted text is not
// scanned again.
func Expand(s string, vals map[string]string) (string, error) {
	var sb strings.Builder
	var missing string
	err := scanAt(s, func(lit string) { sb.WriteString(lit) }, func(name string) {
		v, ok := vals[name]
		if !ok && missing == "" {
			missing = name
		}
		sb.WriteString(v)
	})
	if err != nil {
		return "", err
	}
	if missing != "" {
		return "", fmt.Errorf("placeholder %q has no value", missing)
	}
	return sb.String(), nil
}

func scan(s string, ref func(name string)) error {
	return scanAt(s, func(string) {}, ref)
}

// scanAt walks s, calling lit for literal text (with `$$` already
// collapsed) and ref for each reference.
func scanAt(s string, lit func(string), ref func(name string)) error {
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] != '$' {
			continue
		}
		lit(s[start:i])
		if i+1 >= len(s) {
			return fmt.Errorf("stray '$' at end of %q", s)
		}
		switch s[i+1] {
		case '$':
			lit("$")
			i++
		case '{':
			end := strings.IndexByte(s[i+2:], '}')
			if end < 0 {
				return fmt.Errorf("unterminated placeholder in %q", s)
			}
			name := s[i+2 : i+2+end]
			if !isValidPlaceholderName(name) {
				return fmt.Errorf("invalid placeholder name %q", name)
			}
			ref(name)
			i += 2 + end
		default:
			return fmt.Errorf("'$' must be followed by '{name}' or '$' in %q", s)
		}
		start = i + 1
	}
	lit(s[start:])
	return nil
}
