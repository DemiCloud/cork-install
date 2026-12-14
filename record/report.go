// SPDX-License-Identifier: LGPL-2.1-or-later

// Package record reads and post-processes installer recording reports
// (see cork docs/record.md): run agreement, volatile-key filtering and
// placeholder substitution.
package record

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// MaxSize bounds the report size Parse accepts.
const MaxSize = 8 << 20

type Report struct {
	Meta     Meta       `toml:"meta"`
	File     []File     `toml:"file"`
	Reg      []Reg      `toml:"reg"`
	INI      []INI      `toml:"ini"`
	Shortcut []Shortcut `toml:"shortcut"`
	Deleted  []Deleted  `toml:"deleted"`
}

type Meta struct {
	Input string `toml:"input"`
	Runs  int    `toml:"runs"`
}

type File struct {
	Path   string `toml:"path"`
	Size   int64  `toml:"size"`
	SHA256 string `toml:"sha256"`
}

type Reg struct {
	Key   string `toml:"key"`
	Name  string `toml:"name"`
	Type  string `toml:"type"`
	Value any    `toml:"value"`
}

type INI struct {
	File    string `toml:"file"`
	Section string `toml:"section"`
	Key     string `toml:"key"`
	Value   string `toml:"value"`
}

type Shortcut struct {
	Name    string `toml:"name"`
	Target  string `toml:"target"`
	Args    string `toml:"args"`
	Workdir string `toml:"workdir"`
}

type Deleted struct {
	Path string `toml:"path"`
}

var (
	sha256Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	regTypes  = map[string]bool{"sz": true, "dword": true, "binary": true, "multi_sz": true, "expand_sz": true}
	userSwRe  = regexp.MustCompile(`(?i)^HKEY_(USERS\\[^\\]+|CURRENT_USER)\\Software\\[^\\]+`)
	volatiles = []string{`\uninstall\`, `\explorer\streams`, `\installer\`, `\shell folders`}
)

// Parse reads and validates a report.
func Parse(r io.Reader) (*Report, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxSize {
		return nil, fmt.Errorf("report exceeds %d bytes", MaxSize)
	}
	var rep Report
	dec := toml.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return nil, err
	}
	if err := rep.validate(); err != nil {
		return nil, err
	}
	return &rep, nil
}

func badPath(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || strings.ContainsAny(p, `\:`) {
		return true
	}
	for _, e := range strings.Split(p, "/") {
		if e == ".." {
			return true
		}
	}
	return false
}

func (r *Report) validate() error {
	var errs []error
	add := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }
	if r.Meta.Runs < 1 {
		add("meta.runs must be >= 1")
	}
	for i, f := range r.File {
		if badPath(f.Path) {
			add("file[%d].path invalid: %q", i, f.Path)
		}
		if !sha256Re.MatchString(f.SHA256) {
			add("file[%d].sha256 must be 64 lowercase hex", i)
		}
		if f.Size < 0 {
			add("file[%d].size negative", i)
		}
	}
	for i, g := range r.Reg {
		if g.Key == "" {
			add("reg[%d].key empty", i)
		}
		if !regTypes[g.Type] {
			add("reg[%d].type invalid: %q", i, g.Type)
		}
	}
	for i, n := range r.INI {
		if n.File == "" || n.Section == "" || n.Key == "" {
			add("ini[%d] needs file, section and key", i)
		}
	}
	for i, s := range r.Shortcut {
		if s.Name == "" || strings.ContainsAny(s.Name, `/\:`) {
			add("shortcut[%d].name invalid: %q", i, s.Name)
		}
	}
	for i, d := range r.Deleted {
		if badPath(d.Path) {
			add("deleted[%d].path invalid: %q", i, d.Path)
		}
	}
	return errors.Join(errs...)
}

// keep returns the elements of first for which every later run has an
// equal element (by key, then eq).
func keep[T any](first []T, rest [][]T, key func(T) string, eq func(a, b T) bool) []T {
	maps := make([]map[string]T, len(rest))
	for i, s := range rest {
		maps[i] = make(map[string]T, len(s))
		for _, e := range s {
			maps[i][key(e)] = e
		}
	}
	var out []T
	for _, e := range first {
		ok := true
		for _, m := range maps {
			o, found := m[key(e)]
			if !found || !eq(e, o) {
				ok = false
				break
			}
		}
		if ok {
			out = append(out, e)
		}
	}
	return out
}

func pick[T any](runs []*Report, f func(*Report) []T) (first []T, rest [][]T) {
	first = f(runs[0])
	for _, r := range runs[1:] {
		rest = append(rest, f(r))
	}
	return
}

// Agree keeps only entries present with equal values in every run.
func Agree(runs ...*Report) *Report {
	if len(runs) == 0 {
		return &Report{}
	}
	out := &Report{Meta: Meta{Input: runs[0].Meta.Input, Runs: len(runs)}}
	f, fr := pick(runs, func(r *Report) []File { return r.File })
	out.File = keep(f, fr, func(x File) string { return x.Path }, func(a, b File) bool { return a == b })
	g, gr := pick(runs, func(r *Report) []Reg { return r.Reg })
	out.Reg = keep(g, gr,
		func(x Reg) string { return strings.ToLower(x.Key) + "\x00" + x.Name },
		func(a, b Reg) bool { return a.Type == b.Type && reflect.DeepEqual(a.Value, b.Value) })
	n, nr := pick(runs, func(r *Report) []INI { return r.INI })
	out.INI = keep(n, nr, func(x INI) string { return x.File + "\x00" + x.Section + "\x00" + x.Key },
		func(a, b INI) bool { return a == b })
	s, sr := pick(runs, func(r *Report) []Shortcut { return r.Shortcut })
	out.Shortcut = keep(s, sr, func(x Shortcut) string { return x.Name }, func(a, b Shortcut) bool { return a == b })
	d, dr := pick(runs, func(r *Report) []Deleted { return r.Deleted })
	out.Deleted = keep(d, dr, func(x Deleted) string { return x.Path }, func(a, b Deleted) bool { return a == b })
	return out
}

func volatileKey(key string) bool {
	k := strings.ToLower(key)
	if strings.HasSuffix(k, `\uninstall`) {
		return true
	}
	for _, v := range volatiles {
		if strings.Contains(k, v) {
			return true
		}
	}
	for _, e := range strings.Split(k, `\`) {
		if e == "recentdocs" || strings.HasPrefix(e, "mru") || strings.HasSuffix(e, "mru") {
			return true
		}
	}
	if strings.HasPrefix(k, "hkey_users") || strings.HasPrefix(k, "hkey_current_user") {
		return !userSwRe.MatchString(key)
	}
	return false
}

// DropVolatile removes registry entries that change between runs by nature.
func DropVolatile(r *Report) {
	out := r.Reg[:0]
	for _, g := range r.Reg {
		if !volatileKey(g.Key) {
			out = append(out, g)
		}
	}
	r.Reg = out
}

// Placeholders replaces values equal to a typed input with ${name}.
// inputs maps placeholder name to the literal the input script typed.
func Placeholders(r *Report, inputs map[string]string) {
	names := make([]string, 0, len(inputs))
	for n := range inputs {
		names = append(names, n)
	}
	sort.Strings(names)
	byLit := map[string]string{}
	for _, n := range names {
		if lit := inputs[n]; lit != "" {
			if _, dup := byLit[lit]; !dup {
				byLit[lit] = "${" + n + "}"
			}
		}
	}
	sub := func(s string) string {
		if p, ok := byLit[s]; ok {
			return p
		}
		return s
	}
	for i := range r.Reg {
		if s, ok := r.Reg[i].Value.(string); ok {
			r.Reg[i].Value = sub(s)
		}
	}
	for i := range r.INI {
		r.INI[i].Value = sub(r.INI[i].Value)
	}
	for i := range r.Shortcut {
		r.Shortcut[i].Args = sub(r.Shortcut[i].Args)
	}
}

// Rewrite replaces the install directory in values with ${root}.
func Rewrite(r *Report, root string) {
	if root == "" {
		return
	}
	fwd := strings.ReplaceAll(root, `\`, "/")
	single := strings.ReplaceAll(fwd, "/", `\`)
	double := strings.ReplaceAll(fwd, "/", `\\`)
	// Longest first so a doubled form is not half-replaced.
	forms := []string{double, single, fwd}
	var res []*regexp.Regexp
	seen := map[string]bool{}
	for _, f := range forms {
		if !seen[f] {
			seen[f] = true
			res = append(res, regexp.MustCompile(`(?i)`+regexp.QuoteMeta(f)))
		}
	}
	sub := func(s string) string {
		for _, re := range res {
			s = re.ReplaceAllLiteralString(s, "${root}")
		}
		return s
	}
	for i := range r.Reg {
		if s, ok := r.Reg[i].Value.(string); ok {
			r.Reg[i].Value = sub(s)
		}
	}
	for i := range r.INI {
		r.INI[i].Value = sub(r.INI[i].Value)
	}
	for i := range r.Shortcut {
		s := &r.Shortcut[i]
		s.Target, s.Args, s.Workdir = sub(s.Target), sub(s.Args), sub(s.Workdir)
	}
}
