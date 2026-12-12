// SPDX-License-Identifier: LGPL-2.1-or-later

package extract

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"testing/fstest"
)

type tfile struct {
	name string
	data []byte
}

// makeCab builds a one-folder cabinet. method: 0 stored, 1 MSZIP, 3 claims LZX
// (blocks are stored bytes; only the type matters to the reader).
func makeCab(files []tfile, method uint16, reserve bool) []byte {
	var all []byte
	for _, f := range files {
		all = append(all, f.data...)
	}
	var blocks [][]byte // wire form of each CFDATA after the 8-byte header
	var ulens []int
	prev := []byte(nil)
	for off := 0; off < len(all) || off == 0; off += 32768 {
		end := min(off+32768, len(all))
		chunk := all[off:end]
		if method == 1 {
			var b bytes.Buffer
			b.WriteString("CK")
			w, _ := flate.NewWriterDict(&b, flate.DefaultCompression, prev)
			w.Write(chunk)
			w.Close()
			blocks = append(blocks, b.Bytes())
			prev = chunk
		} else {
			blocks = append(blocks, chunk)
		}
		ulens = append(ulens, len(chunk))
		if end == len(all) {
			break
		}
	}
	rs := 0
	if reserve {
		rs = 3
	}
	var names []byte
	var ftab []byte
	uoff := 0
	for _, f := range files {
		var e [16]byte
		binary.LittleEndian.PutUint32(e[0:], uint32(len(f.data)))
		binary.LittleEndian.PutUint32(e[4:], uint32(uoff))
		ftab = append(ftab, e[:]...)
		ftab = append(ftab, f.name...)
		ftab = append(ftab, 0)
		uoff += len(f.data)
	}
	_ = names
	hdr := 36
	if reserve {
		hdr += 4 + 5
	}
	coffFiles := hdr + 8
	coffData := coffFiles + len(ftab)
	var out bytes.Buffer
	h := make([]byte, 36)
	copy(h, "MSCF")
	binary.LittleEndian.PutUint32(h[16:], uint32(coffFiles))
	h[24], h[25] = 3, 1
	binary.LittleEndian.PutUint16(h[26:], 1)
	binary.LittleEndian.PutUint16(h[28:], uint16(len(files)))
	if reserve {
		binary.LittleEndian.PutUint16(h[30:], 4)
	}
	out.Write(h)
	if reserve {
		out.Write([]byte{5, 0, 0, byte(rs)}) // cbCFHeader=5, cbCFFolder=0, cbCFData=3
		out.Write(make([]byte, 5))
	}
	var fo [8]byte
	binary.LittleEndian.PutUint32(fo[0:], uint32(coffData))
	binary.LittleEndian.PutUint16(fo[4:], uint16(len(blocks)))
	binary.LittleEndian.PutUint16(fo[6:], method)
	out.Write(fo[:])
	out.Write(ftab)
	for i, blk := range blocks {
		var bh [4]byte
		binary.LittleEndian.PutUint16(bh[0:], uint16(len(blk)))
		binary.LittleEndian.PutUint16(bh[2:], uint16(ulens[i]))
		sum := cabSum(bh[:], cabSum(blk, 0))
		var s [4]byte
		binary.LittleEndian.PutUint32(s[:], sum)
		out.Write(s[:])
		out.Write(bh[:])
		out.Write(make([]byte, rs))
		out.Write(blk)
	}
	b := out.Bytes()
	binary.LittleEndian.PutUint32(b[8:], uint32(len(b)))
	return b
}

func testFiles() []tfile {
	rng := rand.New(rand.NewSource(1))
	big := make([]byte, 100000) // crosses 32 KiB blocks; compressible plus noise
	for i := range big {
		big[i] = byte(i / 7)
		if i%11 == 0 {
			big[i] = byte(rng.Intn(256))
		}
	}
	return []tfile{
		{"DATA\\Readme.TXT", []byte("hello cab\r\n")},
		{"data\\big.bin", big},
		{"empty", nil},
	}
}

func TestCabRoundTrip(t *testing.T) {
	for _, method := range []uint16{0, 1} {
		for _, reserve := range []bool{false, true} {
			files := testFiles()
			fsys := fstest.MapFS{"DISC/SETUP.CAB": {Data: makeCab(files, method, reserve)}}
			x, err := New("cab", "DISC/SETUP.CAB", fsys)
			if err != nil {
				t.Fatal(err)
			}
			ents, _ := x.List()
			if len(ents) != 3 || ents[0].Name != "DATA/Readme.TXT" && ents[0].Name != "data/big.bin" {
				t.Fatalf("list: %v", ents)
			}
			for _, f := range files {
				r, err := x.Open("/" + f.name)
				if err != nil {
					t.Fatalf("method %d reserve %v %s: %v", method, reserve, f.name, err)
				}
				got, _ := io.ReadAll(r)
				if !bytes.Equal(got, f.data) {
					t.Errorf("method %d reserve %v %s: content differs", method, reserve, f.name)
				}
			}
			if r, err := x.Open("DATA/README.txt"); err != nil {
				t.Errorf("fold: %v", err)
			} else {
				r.Close()
			}
		}
	}
}

func TestCabCorrupt(t *testing.T) {
	good := makeCab(testFiles(), 1, false)
	// flip a payload byte: checksum must catch it
	bad := append([]byte(nil), good...)
	bad[len(bad)-3] ^= 0xff
	x, err := NewCab(fstest.MapFS{"a.cab": {Data: bad}}, "a.cab")
	if err == nil {
		if _, err = x.Open("empty"); err == nil {
			t.Error("corrupt block accepted")
		}
	}
	// truncations must never panic
	for n := 0; n < len(good); n += 7 {
		x, err := NewCab(fstest.MapFS{"a.cab": {Data: good[:n]}}, "a.cab")
		if err == nil {
			for _, f := range testFiles() {
				if r, err := x.Open(f.name); err == nil {
					io.ReadAll(r)
				}
			}
		}
	}
}

func TestCabLZXUnsupported(t *testing.T) {
	x, err := NewCab(fstest.MapFS{"a.cab": {Data: makeCab(testFiles(), 3, false)}}, "a.cab")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.List(); err != nil {
		t.Fatal(err)
	}
	if _, err := x.Open("empty"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("want ErrUnsupported, got %v", err)
	}
}

// cabextract is an independent check of structure and checksums.
func TestCabAgainstCabextract(t *testing.T) {
	path, err := exec.LookPath("cabextract")
	if err != nil {
		t.Skip("cabextract not installed")
	}
	for _, method := range []uint16{0, 1} {
		files := testFiles()
		dir := t.TempDir()
		cab := filepath.Join(dir, "t.cab")
		os.WriteFile(cab, makeCab(files, method, false), 0o644)
		out := filepath.Join(dir, "out")
		os.Mkdir(out, 0o755)
		if b, err := exec.Command(path, "-q", "-d", out, cab).CombinedOutput(); err != nil {
			t.Fatalf("cabextract method %d: %v\n%s", method, err, b)
		}
		for _, f := range files {
			p := filepath.Join(out, filepath.FromSlash(filepath.ToSlash(f.name)))
			got, err := os.ReadFile(p)
			if err != nil {
				got, err = os.ReadFile(filepath.Join(out, filepath.Join(splitBS(f.name)...)))
			}
			if err != nil || !bytes.Equal(got, f.data) {
				t.Errorf("method %d %s: cabextract output differs (%v)", method, f.name, err)
			}
		}
	}
}

func splitBS(s string) []string {
	var parts []string
	cur := ""
	for _, c := range s {
		if c == '\\' || c == '/' {
			parts = append(parts, cur)
			cur = ""
			continue
		}
		cur += string(c)
	}
	return append(parts, cur)
}
