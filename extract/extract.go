// SPDX-License-Identifier: LGPL-2.1-or-later

// Package extract opens files inside installer sources. An Extractor lists
// entries and opens one as a stream; the replayer picks one by the
// manifest's source.extractor.
package extract

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
)

// Entry is one file inside a source.
type Entry struct {
	Name string // path inside the source, '/' separated
	Size int64
}

type Extractor interface {
	// List returns every file, in a deterministic order.
	List() ([]Entry, error)
	// Open streams one file. Name is matched case-insensitively (ASCII).
	Open(name string) (io.ReadCloser, error)
}

// ErrUnsupported is returned for extractors that are not implemented yet.
var ErrUnsupported = errors.New("extractor not implemented")

// New returns the extractor kind reading archive inside fsys.
func New(kind, archive string, fsys fs.FS) (Extractor, error) {
	switch kind {
	case "loose":
		return NewLoose(fsys, archive)
	case "cab":
		return NewCabSet(fsys, archive)
	case "installshield":
		return NewInstallShield(fsys, archive)
	case "inno":
		return NewInno(fsys, archive)
	case "sierra":
		return NewSierra(fsys, archive)
	}
	return nil, fmt.Errorf("unknown extractor %q", kind)
}
