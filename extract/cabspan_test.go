// SPDX-License-Identifier: LGPL-2.1-or-later

package extract

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"io"
	"strings"
	"testing"
	"testing/fstest"
)

type spanFile struct {
	name       string
	size, uoff int
	folder     uint16
}

type spanBlock struct {
	wire []byte
	cu   int
}

// mkSpanCab builds a one-folder cabinet from prepared blocks.
func mkSpanCab(method uint16, prev, next string, files []spanFile, blocks []spanBlock) []byte {
	var strs []byte
	flags := uint16(0)
	if prev != "" {
		flags |= 1
		strs = append(strs, prev+"\x00disk\x00"...)
	}
	if next != "" {
		flags |= 2
		strs = append(strs, next+"\x00disk\x00"...)
	}
	var ftab []byte
	for _, f := range files {
		var e [16]byte
		binary.LittleEndian.PutUint32(e[0:], uint32(f.size))
		binary.LittleEndian.PutUint32(e[4:], uint32(f.uoff))
		binary.LittleEndian.PutUint16(e[8:], f.folder)
		ftab = append(ftab, e[:]...)
		ftab = append(ftab, f.name...)
		ftab = append(ftab, 0)
	}
	coffFiles := 36 + len(strs) + 8
	coffData := coffFiles + len(ftab)
	h := make([]byte, 36)
	copy(h, "MSCF")
	binary.LittleEndian.PutUint32(h[16:], uint32(coffFiles))
	h[24], h[25] = 3, 1
	binary.LittleEndian.PutUint16(h[26:], 1)
	binary.LittleEndian.PutUint16(h[28:], uint16(len(files)))
	binary.LittleEndian.PutUint16(h[30:], flags)
	var out bytes.Buffer
	out.Write(h)
	out.Write(strs)
	var fo [8]byte
	binary.LittleEndian.PutUint32(fo[0:], uint32(coffData))
	binary.LittleEndian.PutUint16(fo[4:], uint16(len(blocks)))
	binary.LittleEndian.PutUint16(fo[6:], method)
	out.Write(fo[:])
	out.Write(ftab)
	for _, b := range blocks {
		var d [8]byte
		binary.LittleEndian.PutUint16(d[4:], uint16(len(b.wire)))
		binary.LittleEndian.PutUint16(d[6:], uint16(b.cu))
		binary.LittleEndian.PutUint32(d[0:], cabSum(d[4:8], cabSum(b.wire, 0)))
		out.Write(d[:])
		out.Write(b.wire)
	}
	total := out.Bytes()
	binary.LittleEndian.PutUint32(total[8:], uint32(len(total)))
	return total
}

// wireBlocks splits data into 1000-byte blocks in the given method.
func wireBlocks(method uint16, data []byte) []spanBlock {
	var out []spanBlock
	var prev []byte
	for off := 0; off < len(data); off += 1000 {
		chunk := data[off:min(off+1000, len(data))]
		if method == cabMSZip {
			var b bytes.Buffer
			b.WriteString("CK")
			w, _ := flate.NewWriterDict(&b, flate.DefaultCompression, prev)
			w.Write(chunk)
			w.Close()
			out = append(out, spanBlock{b.Bytes(), len(chunk)})
			prev = chunk
		} else {
			out = append(out, spanBlock{chunk, len(chunk)})
		}
	}
	return out
}

func TestCabSetSpanning(t *testing.T) {
	mk := func(n, seed int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte((i*seed + i/7) % 251)
		}
		return b
	}
	f1, f2, f3 := mk(700, 3), mk(2600, 5), mk(1500, 11)
	all := append(append(append([]byte(nil), f1...), f2...), f3...)
	for _, method := range []uint16{cabNone, cabMSZip} {
		for _, split := range []bool{false, true} {
			name := map[uint16]string{cabNone: "stored", cabMSZip: "mszip"}[method]
			if split {
				name += "/split block"
			}
			t.Run(name, func(t *testing.T) {
				blks := wireBlocks(method, all)
				if len(blks) < 4 {
					t.Fatalf("test data gives %d blocks", len(blks))
				}
				a, b := blks[:2], blks[2:]
				if split { // block 2 begins in cabinet A and ends in B
					w := blks[2].wire
					h := len(w) / 2
					a = append(append([]spanBlock(nil), blks[:2]...), spanBlock{w[:h], 0})
					b = append([]spanBlock{{w[h:], blks[2].cu}}, blks[3:]...)
				}
				ca := mkSpanCab(method, "", "SETUP2.CAB", []spanFile{
					{"one.dat", len(f1), 0, 0},
					{"two.dat", len(f2), len(f1), 0xFFFE},
				}, a)
				cb := mkSpanCab(method, "SETUP1.CAB", "", []spanFile{
					{"two.dat", len(f2), len(f1), 0xFFFD},
					{"three.dat", len(f3), len(f1) + len(f2), 0},
				}, b)
				fsys := fstest.MapFS{
					"disc/SETUP1.CAB": {Data: ca},
					"disc/SETUP2.CAB": {Data: cb},
				}
				x, err := New("cab", "disc/SETUP?.CAB", fsys)
				if err != nil {
					t.Fatal(err)
				}
				es, err := x.List()
				if err != nil || len(es) != 3 {
					t.Fatalf("List = %v, %v", es, err)
				}
				for n, want := range map[string][]byte{"one.dat": f1, "two.dat": f2, "three.dat": f3} {
					r, err := x.Open(strings.ToUpper(n))
					if err != nil {
						t.Fatalf("%s: %v", n, err)
					}
					got, _ := io.ReadAll(r)
					if !bytes.Equal(got, want) {
						t.Errorf("%s: wrong contents (%d bytes)", n, len(got))
					}
				}
			})
		}
	}
}

func TestCabSpanningAlone(t *testing.T) {
	ca := mkSpanCab(cabNone, "", "SETUP2.CAB", []spanFile{{"two.dat", 10, 0, 0xFFFE}}, wireBlocks(cabNone, make([]byte, 10)))
	if _, err := NewCab(fstest.MapFS{"a.cab": {Data: ca}}, "a.cab"); err == nil {
		t.Fatal("single spanning cabinet opened")
	}
	// the set is missing its second cabinet: opening the spanned file fails cleanly
	x, err := New("cab", "SETUP?.CAB", fstest.MapFS{"SETUP1.CAB": {Data: ca}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.Open("two.dat"); err == nil {
		t.Fatal("opened file whose cabinet is missing")
	}
}
