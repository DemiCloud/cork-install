// SPDX-License-Identifier: LGPL-2.1-or-later

package extract

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"
	"testing/fstest"
)

// bitWriter emits an LSB-first bit stream.
type bitWriter struct {
	out []byte
	acc uint
	n   uint
}

func (w *bitWriter) put(v int, k uint) {
	for i := uint(0); i < k; i++ {
		w.acc |= uint(v>>i&1) << w.n
		if w.n++; w.n == 8 {
			w.out = append(w.out, byte(w.acc))
			w.acc, w.n = 0, 0
		}
	}
}

// putCode writes symbol s of table h the way the format does: canonical
// code, most significant bit first, every bit inverted.
func (w *bitWriter) putCode(h *dclHuff, s int) {
	first, idx := 0, 0
	for l := 1; l < 16; l++ {
		c := h.count[l]
		for i := 0; i < c; i++ {
			if h.symbol[idx+i] == s {
				v := first + i
				for b := l - 1; b >= 0; b-- {
					w.put((v>>b&1)^1, 1)
				}
				return
			}
		}
		idx += c
		first = (first + c) << 1
	}
	panic("symbol has no code")
}

func (w *bitWriter) bytes() []byte {
	if w.n > 0 {
		return append(w.out, byte(w.acc))
	}
	return w.out
}

// dclStore builds a DCL stream of literals followed by the end marker, and
// one back-reference when rep is set (copies the last 3 bytes).
func dclStore(data []byte, rep bool) []byte {
	w := &bitWriter{}
	w.put(0, 8)
	w.put(6, 8)
	for _, c := range data {
		w.put(0, 1)
		w.put(int(c), 8)
	}
	if rep {
		w.put(1, 1)
		w.putCode(&dclLen, 0) // length 3
		w.putCode(&dclDst, 0)
		w.put(2, 6) // distance 3
	}
	w.put(1, 1)
	w.putCode(&dclLen, 15)
	w.put(519-264, 8)
	return w.bytes()
}

func TestDCLRoundTrip(t *testing.T) {
	got, err := explodeDCL(dclStore([]byte("abcdef"), true), 100)
	if err != nil || string(got) != "abcdefdef" {
		t.Fatalf("got %q %v", got, err)
	}
	if _, err := explodeDCL(dclStore([]byte("abcdef"), true), 8); err == nil {
		t.Fatal("output limit not enforced")
	}
	if _, err := explodeDCL([]byte{0, 6, 1}, 100); err == nil {
		t.Fatal("truncated stream accepted")
	}
	if _, err := explodeDCL([]byte{0, 9, 0}, 100); err == nil {
		t.Fatal("bad header accepted")
	}
}

func sierraRecord(name string, comp int, prefix []byte) []byte {
	r := append([]byte("DH91"+name+"\x00"), prefix...)
	r = binary.LittleEndian.AppendUint32(r, uint32(comp))
	return append(r, 0xbe, 0x22, 0xc6, 0x96) // date, time
}

func sierraArchive(members map[string][]byte, order []string) []byte {
	a := []byte("DISK01")
	var body []byte
	for i, n := range order {
		s := dclStore(members[n], false)
		pre := []byte{0x13}
		if i%2 == 1 {
			pre = []byte{0xfa, 0x13, 0xfa, 0x13}
		}
		a = append(a, sierraRecord(n, len(s), pre)...)
		body = append(body, s...)
	}
	a = append(a, []byte("DH91THE_END\x00\x80\x00\xfa\x13\xfa\x13\x00\x00\x00\x00\x00\x00\x00\x00")...)
	return append(a, body...)
}

const sierraINF = "[Setup]\r\nSetupSize=1\r\n[Files]\r\n" +
	"README.TXT,NOARCHIVE,1,5,1\r\n" +
	"*DESTDIR\\SAVE\\G.000,NOARCHIVE,1,1,1\r\n" +
	"*DESTDIR\\RDATA\\ONE.DAT,data.000,3,1\r\n" +
	"TWO.BIN,data.000,6,1\r\n" +
	"BIG.DAT,3dres.000,9,96\r\n" +
	"*SYSTEMDIR\\X.DLL,data.000,3,1\r\n"

func TestSierra(t *testing.T) {
	fsys := fstest.MapFS{
		"Disc/SIERRA.INF": {Data: []byte(sierraINF)},
		"Disc/readme.txt": {Data: []byte("hello")},
		"Disc/G.000":      {Data: []byte("g")},
		"Disc/DATA.000": {Data: sierraArchive(map[string][]byte{
			"ONE.DAT": []byte("one"), "TWO.BIN": []byte("twotwo"), "X.DLL": []byte("dll"),
		}, []string{"ONE.DAT", "TWO.BIN", "X.DLL"})},
	}
	e, err := New("sierra", "Disc/SIERRA.INF", fsys)
	if err != nil {
		t.Fatal(err)
	}
	l, err := e.List()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, x := range l {
		names = append(names, x.Name)
	}
	if strings.Join(names, ",") != "RDATA/ONE.DAT,README.TXT,SAVE/G.000,SIERRA.INF,TWO.BIN" {
		t.Fatalf("list = %v", names)
	}
	for name, want := range map[string]string{"readme.txt": "hello", "rdata/one.dat": "one", "save/g.000": "g", "TWO.BIN": "twotwo"} {
		if got, err := read(t, e, name); err != nil || got != want {
			t.Fatalf("%s: %q %v", name, got, err)
		}
	}
	if _, err := e.Open("BIG.DAT"); err == nil {
		t.Fatal("option-group file listed")
	}
}

func TestSierraHostile(t *testing.T) {
	good := sierraArchive(map[string][]byte{"ONE.DAT": []byte("one")}, []string{"ONE.DAT"})
	inf := "[Files]\r\nONE.DAT,data.000,3,1\r\n"
	for name, data := range map[string][]byte{
		"truncated":  good[:20],
		"bad magic":  append([]byte("XXXXXX"), good[6:]...),
		"short body": good[:len(good)-3],
		"no end":     bytes.ReplaceAll(good, []byte("THE_END"), []byte("THE_EN\x00")),
	} {
		fsys := fstest.MapFS{"SIERRA.INF": {Data: []byte(inf)}, "DATA.000": {Data: data}}
		e, err := NewSierra(fsys, "SIERRA.INF")
		if err != nil {
			continue
		}
		rc, err := e.Open("ONE.DAT")
		if err == nil {
			_, err = io.ReadAll(rc)
		}
		if err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// Wrong size in the INF is caught.
	fsys := fstest.MapFS{"SIERRA.INF": {Data: []byte("[Files]\r\nONE.DAT,data.000,4,1\r\n")}, "DATA.000": {Data: good}}
	e, err := NewSierra(fsys, "SIERRA.INF")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Open("ONE.DAT"); err == nil {
		t.Fatal("size mismatch accepted")
	}
}

func TestSierraToggledAndPatterns(t *testing.T) {
	inf := "[Files]\r\n" +
		"one.dat,NOARCHIVE,1,3,1\r\n" +
		"win.exe,NOARCHIVE,1,3,0\r\n" +
		"win95.exe,NOARCHIVE,1,3,0\r\n" +
		"other.exe,NOARCHIVE,1,3,0\r\n" +
		"prog.exe,NOARCHIVE,1,3,0\r\n" +
		"off.exe,NOARCHIVE,1,3,0\r\n" +
		"*.pat,NOARCHIVE,1,9,1\r\n" +
		"*DESTDIR\\*.msg,NOARCHIVE,1,9,1\r\n" +
		"*SYSTEMDIR\\*.dll,NOARCHIVE,1,9,1\r\n" +
		"none.*,NOARCHIVE,1,9,1\r\n" +
		"[Script]\r\n" +
		"TOGGLEON(WIN.EXE)\r\n" +
		"ONWIN95ONLY\r\nTOGGLEON(win95.exe)\r\n" +
		"ADDPROGMANITEM *DESTDIR\\PROG.EXE -s1, Title, *DESTDIR\\prog.ico\r\n" +
		";TOGGLEON(off.exe)\r\n"
	fsys := fstest.MapFS{
		"Disc/SIERRA.INF": {Data: []byte(inf)},
		"Disc/one.dat":    {Data: []byte("1")},
		"Disc/WIN.EXE":    {Data: []byte("w")},
		"Disc/win95.exe":  {Data: []byte("w95")},
		"Disc/other.exe":  {Data: []byte("o")},
		"Disc/prog.exe":   {Data: []byte("p")},
		"Disc/off.exe":    {Data: []byte("x")},
		"Disc/A.PAT":      {Data: []byte("a")},
		"Disc/b.pat":      {Data: []byte("b")},
		"Disc/c.msg":      {Data: []byte("c")},
		"Disc/s.dll":      {Data: []byte("s")},
	}
	e, err := New("sierra", "Disc/SIERRA.INF", fsys)
	if err != nil {
		t.Fatal(err)
	}
	l, err := e.List()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, x := range l {
		names = append(names, x.Name)
	}
	if got := strings.Join(names, ","); got != "A.PAT,SIERRA.INF,b.pat,c.msg,one.dat,prog.exe,win.exe,win95.exe" {
		t.Fatalf("list = %v", names)
	}
}
