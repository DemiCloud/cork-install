// SPDX-License-Identifier: LGPL-2.1-or-later

// Package regedit writes manifest registry entries as a REGEDIT4 file.
//
// The output matches doszer's w9xreg.WriteReg byte for byte, after the
// entries are sorted (WriteReg itself does not sort). See docs/install.md
// in the cork repository for the rules.
package regedit

import (
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/DemiCloud/cork-install/manifest"
)

// Write sorts regs and writes them to w as REGEDIT4 with CRLF line endings.
// Keys and then values are ordered by ASCII-folded name; manifest order
// breaks ties. A key keeps the spelling of its first entry. Two entries for
// the same key and value name (folded) are an error.
func Write(w io.Writer, regs []manifest.Reg) error {
	type item struct {
		key, name string // folded
		reg       manifest.Reg
		line      string
	}
	items := make([]item, len(regs))
	seen := map[[2]string]bool{}
	for i, r := range regs {
		text, err := line(r)
		if err != nil {
			return fmt.Errorf("reg[%d]: %w", i, err)
		}
		name := r.Name
		if name == "@" {
			name = ""
		}
		// The default value sorts first, as REGEDIT lists it.
		it := item{key: fold(r.Key), name: fold(name), reg: r, line: text}
		id := [2]string{it.key, it.name}
		if seen[id] {
			return fmt.Errorf("reg[%d]: duplicate value %q in key %q", i, name, r.Key)
		}
		seen[id] = true
		items[i] = it
	}

	// Header spelling: first entry of each folded key, in manifest order.
	spelling := map[string]string{}
	for _, it := range items {
		if _, ok := spelling[it.key]; !ok {
			spelling[it.key] = it.reg.Key
		}
	}
	sort.SliceStable(items, func(a, b int) bool {
		if items[a].key != items[b].key {
			return items[a].key < items[b].key
		}
		return items[a].name < items[b].name
	})

	var b strings.Builder
	b.WriteString("REGEDIT4\r\n")
	last := ""
	for _, it := range items {
		if it.key != last {
			fmt.Fprintf(&b, "\r\n[%s]\r\n", spelling[it.key])
			last = it.key
		}
		b.WriteString(it.line)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func fold(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// line formats one value line, CRLF included.
func line(r manifest.Reg) (string, error) {
	name := "@"
	if r.Name != "" && r.Name != "@" {
		name = quote(r.Name)
	}
	switch r.Type {
	case "string":
		s, ok := r.Value.(string)
		if !ok {
			return "", fmt.Errorf("string value is %T", r.Value)
		}
		if strings.IndexByte(s, 0) >= 0 {
			return "", fmt.Errorf("string value contains NUL")
		}
		return name + "=" + quote(s) + "\r\n", nil
	case "dword":
		var v int64
		switch n := r.Value.(type) {
		case int:
			v = int64(n)
		case int64:
			v = n
		default:
			return "", fmt.Errorf("dword value is %T", r.Value)
		}
		if v < 0 || v > 0xFFFFFFFF {
			return "", fmt.Errorf("dword value %d out of range", v)
		}
		return fmt.Sprintf("%s=dword:%08x\r\n", name, v), nil
	case "binary":
		s, ok := r.Value.(string)
		if !ok {
			return "", fmt.Errorf("binary value is %T", r.Value)
		}
		data, err := hex.DecodeString(s)
		if err != nil {
			return "", fmt.Errorf("binary value: %w", err)
		}
		return hexLine(name+"=hex:", data), nil
	case "expand_string":
		s, ok := r.Value.(string)
		if !ok {
			return "", fmt.Errorf("expand_string value is %T", r.Value)
		}
		if strings.IndexByte(s, 0) >= 0 {
			return "", fmt.Errorf("expand_string value contains NUL")
		}
		return hexLine(name+"=hex(2):", append([]byte(s), 0)), nil
	case "multi_string":
		var data []byte
		switch v := r.Value.(type) {
		case []string:
			for _, s := range v {
				data = appendMulti(data, s)
			}
		case []any:
			for _, e := range v {
				s, ok := e.(string)
				if !ok {
					return "", fmt.Errorf("multi_string element is %T", e)
				}
				data = appendMulti(data, s)
			}
		default:
			return "", fmt.Errorf("multi_string value is %T", r.Value)
		}
		data = append(data, 0)
		return hexLine(name+"=hex(7):", data), nil
	}
	return "", fmt.Errorf("unknown type %q", r.Type)
}

func appendMulti(data []byte, s string) []byte {
	data = append(data, s...)
	return append(data, 0)
}

// hexLine writes bytes as comma-separated hex, wrapped with a trailing
// backslash before column 80, as REGEDIT does.
func hexLine(prefix string, data []byte) string {
	var b strings.Builder
	b.WriteString(prefix)
	col := len(prefix)
	for i, c := range data {
		s := fmt.Sprintf("%02x", c)
		if i < len(data)-1 {
			s += ","
		}
		if col+len(s) > 77 && i > 0 {
			b.WriteString("\\\r\n  ")
			col = 2
		}
		b.WriteString(s)
		col += len(s)
	}
	b.WriteString("\r\n")
	return b.String()
}

func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}
