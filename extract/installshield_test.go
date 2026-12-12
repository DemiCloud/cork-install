// SPDX-License-Identifier: LGPL-2.1-or-later

package extract

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
)

// makeISCab builds a major-5 header-in-cab archive with one directory and
// the given files; flags per file: 4 compressed, 2 obfuscated.
type isTest struct {
	name  string
	data  []byte
	flags int
}

func makeISCab(files []isTest) []byte {
	le := binary.LittleEndian
	// payload first, after a 20-byte common header + 40-byte volume header
	var body bytes.Buffer
	type rec struct{ off, comp int }
	recs := make([]rec, len(files))
	const dataStart = 20 + 40
	for i, f := range files {
		raw := f.data
		if f.flags&4 != 0 {
			var c bytes.Buffer
			w, _ := flate.NewWriter(&c, 6)
			w.Write(f.data)
			w.Close()
			raw = make([]byte, 2, 2+c.Len())
			le.PutUint16(raw, uint16(c.Len()))
			raw = append(raw, c.Bytes()...)
		}
		if f.flags&2 != 0 { // inverse of the deobfuscation
			enc := make([]byte, len(raw))
			for k, b := range raw {
				v := b + byte(k%0x47)
				v = v<<2 | v>>6
				enc[k] = v ^ 0xd5
			}
			raw = enc
		}
		recs[i] = rec{dataStart + body.Len(), len(raw)}
		body.Write(raw)
	}
	cdo := dataStart + body.Len()
	// descriptor: 0x30 bytes, then table (1 dir + n files), strings, file descriptors
	n := len(files)
	table := 4 * (1 + n)
	strs := new(bytes.Buffer)
	strs.WriteString("dir\x00")
	nameOff := make([]int, n)
	for i, f := range files {
		nameOff[i] = strs.Len()
		strs.WriteString(f.name + "\x00")
	}
	ftoff := 0x30
	descBase := table + strs.Len() // relative to ftoff
	b := make([]byte, ftoff+descBase+0x3a*n)
	le.PutUint32(b[0xc:], uint32(ftoff))
	le.PutUint32(b[0x1c:], 1)
	le.PutUint32(b[0x28:], uint32(n))
	le.PutUint32(b[ftoff:], uint32(table)) // dir 0 name at start of strings
	copy(b[ftoff+table:], strs.Bytes())
	for i, f := range files {
		rel := descBase + 0x3a*i
		le.PutUint32(b[ftoff+4*(1+i):], uint32(rel))
		d := b[ftoff+rel:]
		le.PutUint32(d, uint32(table+nameOff[i]))
		le.PutUint16(d[8:], uint16(f.flags))
		le.PutUint32(d[0xa:], uint32(len(f.data)))
		le.PutUint32(d[0xe:], uint32(recs[i].comp))
		le.PutUint32(d[0x26:], uint32(recs[i].off))
	}
	hdr := make([]byte, 60)
	le.PutUint32(hdr, isSig)
	le.PutUint32(hdr[4:], 0x01005100)
	le.PutUint32(hdr[12:], uint32(cdo))
	le.PutUint32(hdr[16:], uint32(len(b)))
	le.PutUint32(hdr[20+8:], 0)
	le.PutUint32(hdr[20+12:], uint32(n-1))
	out := append(hdr, body.Bytes()...)
	return append(out, b...)
}

func TestInstallShieldSynthetic(t *testing.T) {
	big := bytes.Repeat([]byte("cork installshield "), 500)
	files := []isTest{
		{"a.bin", []byte("stored"), 0},
		{"B.TXT", big, 4},
		{"c.dat", []byte("obfuscated and stored"), 2},
		{"d.dat", big, 6},
	}
	x, err := New("installshield", "data1.cab", fstest.MapFS{"data1.cab": {Data: makeISCab(files)}})
	if err != nil {
		t.Fatal(err)
	}
	l, _ := x.List()
	if len(l) != 4 || l[0].Name != "dir/B.TXT" {
		t.Fatalf("list: %v", l)
	}
	for _, f := range files {
		r, err := x.Open("DIR/" + f.name)
		if err != nil {
			t.Fatal(f.name, err)
		}
		got, _ := io.ReadAll(r)
		if !bytes.Equal(got, f.data) {
			t.Errorf("%s differs", f.name)
		}
	}
	if _, err := x.Open("nope"); err == nil {
		t.Error("missing file opened")
	}
}

// CORK_IS_FIXTURES=<dir of .cab> CORK_IS_OUT=<dir> dumps every file of one
// set for comparison with another extractor; skipped otherwise.
func TestInstallShieldFixture(t *testing.T) {
	cab, out := os.Getenv("CORK_IS_CAB"), os.Getenv("CORK_IS_OUT")
	if cab == "" || out == "" {
		t.Skip("CORK_IS_CAB / CORK_IS_OUT not set")
	}
	x, err := NewInstallShield(os.DirFS(filepath.Dir(cab)), filepath.Base(cab))
	if err != nil {
		t.Fatal(err)
	}
	l, _ := x.List()
	for _, e := range l {
		r, err := x.Open(e.Name)
		if err != nil {
			t.Errorf("%s: %v", e.Name, err)
			continue
		}
		p := filepath.Join(out, filepath.FromSlash(e.Name))
		os.MkdirAll(filepath.Dir(p), 0o755)
		w, _ := os.Create(p)
		io.Copy(w, r)
		w.Close()
	}
	t.Logf("%d files", len(l))
}
