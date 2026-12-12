// SPDX-License-Identifier: LGPL-2.1-or-later

package extract

import (
	"io/fs"
	"strings"
	"testing"
	"time"
)

// loopFS is a hostile fs.FS: every directory holds one subdirectory "d".
type loopFS struct{}

type loopDir struct{ name string }

func (loopFS) Open(name string) (fs.File, error) { return &loopDir{name}, nil }

func (d *loopDir) Stat() (fs.FileInfo, error) { return loopInfo{d.name}, nil }
func (d *loopDir) Read([]byte) (int, error)   { return 0, fs.ErrInvalid }
func (d *loopDir) Close() error               { return nil }
func (d *loopDir) ReadDir(n int) ([]fs.DirEntry, error) {
	return []fs.DirEntry{fs.FileInfoToDirEntry(loopInfo{"d"})}, nil
}

type loopInfo struct{ name string }

func (i loopInfo) Name() string     { return i.name }
func (loopInfo) Size() int64        { return 0 }
func (loopInfo) Mode() fs.FileMode  { return fs.ModeDir | 0o755 }
func (loopInfo) ModTime() time.Time { return time.Time{} }
func (loopInfo) IsDir() bool        { return true }
func (loopInfo) Sys() any           { return nil }

func TestLooseListRejectsDirectoryLoop(t *testing.T) {
	l := &Loose{fsys: loopFS{}, root: "."}
	_, err := l.List()
	if err == nil || !strings.Contains(err.Error(), "nested deeper") {
		t.Fatalf("err = %v, want nesting error", err)
	}
}
