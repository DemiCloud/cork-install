// SPDX-License-Identifier: LGPL-2.1-or-later

package scan

import (
	"io"

	"github.com/DemiCloud/cork-install/manifest"
	"github.com/pelletier/go-toml/v2"
)

// The draft only ever sets a few fields, so it is encoded through slim
// mirror types that leave empty ones out.
type draft struct {
	SchemaVersion int                 `toml:"schema_version"`
	Media         []manifest.Media    `toml:"media"`
	Source        manifest.Source     `toml:"source"`
	Skip          []draftSkip         `toml:"skip,omitempty"`
	File          []draftFile         `toml:"file"`
	Reg           []manifest.Reg      `toml:"reg,omitempty"`
	INI           []manifest.INI      `toml:"ini,omitempty"`
	Shortcut      []manifest.Shortcut `toml:"shortcut,omitempty"`
	Meta          map[string]any      `toml:"meta,omitempty"`
}

type draftSkip struct {
	Name   string `toml:"name"`
	SHA256 string `toml:"sha256"`
}

type draftFile struct {
	Media  int    `toml:"media,omitempty"`
	From   string `toml:"from"`
	Size   int64  `toml:"size"`
	SHA256 string `toml:"sha256"`
	To     string `toml:"to"`
}

// Write encodes a scan draft as TOML. It covers only what Scan produces:
// media, source, files, registry, INI, shortcuts and meta.
func Write(w io.Writer, m *manifest.Manifest) error {
	d := draft{SchemaVersion: m.SchemaVersion, Media: m.Media, Source: m.Source, Reg: m.Reg, INI: m.INI, Shortcut: m.Shortcut, Meta: m.Meta}
	for _, s := range m.Skip {
		d.Skip = append(d.Skip, draftSkip{Name: s.Name, SHA256: s.SHA256})
	}
	for _, f := range m.File {
		d.File = append(d.File, draftFile{Media: f.Media, From: f.From, Size: f.Size, SHA256: f.SHA256, To: f.To})
	}
	return toml.NewEncoder(w).Encode(d)
}
