// SPDX-License-Identifier: LGPL-2.1-or-later

package outhash

import (
	"strings"
	"testing"
)

// Expected values come from an independent Python implementation of the
// format in docs/install.md.
func TestSum(t *testing.T) {
	tests := []struct {
		name    string
		entries []Entry
		want    string
	}{
		{"empty", nil, "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{"one", []Entry{FromContent("game.exe", []byte("abc"))},
			"sha256:cfbea77978b7a04a2d9fa97c9d73954955bf74c9f28f8097a5d44aa0ce96f498"},
		// "Data/B.dat" sorts after "data/_x" only if paths are folded first.
		{"mixed case order", []Entry{
			FromContent("Zed.txt", []byte("z")),
			FromContent("alpha.txt", nil),
			FromContent("Data/B.dat", []byte("a\r\nb")),
			FromContent("data/_x", []byte("1")),
		}, "sha256:7e45b9d410a9c8c35880e6d505e3fead2c84e2b5e3b658aeb1ed816d3c977858"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Sum(tt.entries)
			if err != nil || got != tt.want {
				t.Fatalf("got %q, %v; want %q", got, err, tt.want)
			}
			// Input order must not matter.
			rev := make([]Entry, len(tt.entries))
			for i, e := range tt.entries {
				rev[len(rev)-1-i] = e
			}
			if got2, _ := Sum(rev); got2 != tt.want {
				t.Fatalf("order dependent: %q", got2)
			}
		})
	}
}

func TestSumErrors(t *testing.T) {
	tests := []struct {
		name    string
		entries []Entry
		want    string
	}{
		{"fold collision", []Entry{{Path: "A.txt"}, {Path: "a.TXT"}}, "collide"},
		{"bad path", []Entry{{Path: "../x"}}, "../x"},
		{"absolute", []Entry{{Path: "/x"}}, "/x"},
		{"negative size", []Entry{{Path: "x", Size: -1}}, "negative"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Sum(tt.entries)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want substring %q", err, tt.want)
			}
		})
	}
}
