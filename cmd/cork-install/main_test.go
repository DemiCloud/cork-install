// SPDX-License-Identifier: LGPL-2.1-or-later

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestInstallLoose(t *testing.T) {
	disc := t.TempDir()
	for name, body := range map[string]string{
		"setup.ins":      "x",
		"Data/level.dat": "level",
		"game.exe":       "exe",
	} {
		p := filepath.Join(disc, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out := t.TempDir()
	var so, se bytes.Buffer
	if code := run([]string{"install", disc, out}, &so, &se); code != 0 {
		t.Fatalf("exit %d: %s", code, se.String())
	}
	b, err := os.ReadFile(filepath.Join(out, "game", "Data", "level.dat"))
	if err != nil || string(b) != "level" {
		t.Fatalf("level.dat: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(out, "game", "setup.ins")); err == nil {
		t.Fatal("installer script was installed")
	}
}

func TestUsage(t *testing.T) {
	var so, se bytes.Buffer
	if code := run([]string{"install", "only-one"}, &so, &se); code != 2 {
		t.Fatalf("exit %d", code)
	}
}
