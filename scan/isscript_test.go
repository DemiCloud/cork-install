// SPDX-License-Identifier: LGPL-2.1-or-later

package scan

import (
	"reflect"
	"testing"
)

func lit(s string) []byte {
	return append([]byte{0x61, byte(len(s)), 0}, s...)
}

func TestScriptHints(t *testing.T) {
	var b []byte
	b = append(b, 0x13, 0, 0x52)
	for _, s := range []string{
		`SOFTWARE\Example Co\Game`, `SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION\FONTS`,
		"game.ini", "Corecomp.ini", `PROGRAM\GAME.EXE`, "notepad.exe", "uninst.exe", "Unable to read game.ini.",
	} {
		b = append(b, lit(s)...)
		b = append(b, 0x21, 0)
	}
	regs, inis, progs := scriptHints(b)
	if !reflect.DeepEqual(regs, []string{`SOFTWARE\Example Co\Game`}) {
		t.Errorf("regs = %q", regs)
	}
	if !reflect.DeepEqual(inis, []string{"game.ini"}) {
		t.Errorf("inis = %q", inis)
	}
	if !reflect.DeepEqual(progs, []string{`PROGRAM\GAME.EXE`}) {
		t.Errorf("progs = %q", progs)
	}
}
