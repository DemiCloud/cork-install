// SPDX-License-Identifier: LGPL-2.1-or-later

// Package outhash computes the output tree hash defined in docs/install.md:
// sha256 over entries sorted bytewise by ASCII-folded path, each entry
// "path NUL size NUL sha256hex LF".
package outhash

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"

	"github.com/DemiCloud/cork-install/manifest"
)

// Entry is one output file.
type Entry struct {
	Path   string // relative, "/" separated, output tree case
	Size   int64
	SHA256 [32]byte
}

// FromContent builds an Entry from file content.
func FromContent(path string, data []byte) Entry {
	return Entry{Path: path, Size: int64(len(data)), SHA256: sha256.Sum256(data)}
}

func fold(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// Sum returns "sha256:<hex>" for the entries.
func Sum(entries []Entry) (string, error) {
	type item struct {
		key string
		e   Entry
	}
	items := make([]item, len(entries))
	for i, e := range entries {
		if err := manifest.ValidatePath(e.Path); err != nil {
			return "", fmt.Errorf("entry %q: %w", e.Path, err)
		}
		if e.Size < 0 {
			return "", fmt.Errorf("entry %q: negative size", e.Path)
		}
		items[i] = item{fold(e.Path), e}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].key < items[j].key })
	for i := 1; i < len(items); i++ {
		if items[i].key == items[i-1].key {
			return "", fmt.Errorf("entries %q and %q collide after case folding", items[i-1].e.Path, items[i].e.Path)
		}
	}
	h := sha256.New()
	for _, it := range items {
		h.Write([]byte(it.e.Path))
		h.Write([]byte{0})
		h.Write([]byte(strconv.FormatInt(it.e.Size, 10)))
		h.Write([]byte{0})
		h.Write([]byte(hex.EncodeToString(it.e.SHA256[:])))
		h.Write([]byte{'\n'})
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}
