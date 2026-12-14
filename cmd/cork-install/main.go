// SPDX-License-Identifier: LGPL-2.1-or-later

// Command cork-install drafts manifests from disc contents and installs them.
package main

import (
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	cinstall "github.com/DemiCloud/cork-install"
	"github.com/DemiCloud/cork-install/manifest"
	"github.com/DemiCloud/cork-install/merge"
	"github.com/DemiCloud/cork-install/record"
	"github.com/DemiCloud/cork-install/scan"
)

const usage = `cork-install: install a game disc without Windows

usage: cork-install scan [-label L] [-loose] [-o FILE] DIR
       cork-install install [-label L] [-loose] [-m FILE] DIR OUT
       cork-install merge [-o FILE] SCAN REPORT

  -label L  volume label
  -loose    treat a disc without an InstallShield script as loose files
  -o FILE   write the manifest to FILE (default stdout)
  -m FILE   replay this manifest instead of scanning DIR
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func runMerge(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("merge", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	out := fl.String("o", "", "")
	if err := fl.Parse(args); err != nil || fl.NArg() != 2 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "cork-install:", err)
		return 1
	}
	sf, err := os.Open(fl.Arg(0))
	if err != nil {
		return fail(err)
	}
	sm, err := manifest.Parse(sf)
	sf.Close()
	if err != nil {
		return fail(err)
	}
	rf, err := os.Open(fl.Arg(1))
	if err != nil {
		return fail(err)
	}
	rep, err := record.Parse(rf)
	rf.Close()
	if err != nil {
		return fail(err)
	}
	res, err := merge.Merge(sm, rep)
	if err != nil {
		return fail(err)
	}
	for _, p := range res.Unmatched {
		fmt.Fprintln(stderr, "unmatched:", p)
	}
	for n := range res.Manifest.Placeholder {
		fmt.Fprintln(stderr, "placeholder:", n, "(fill in description and default)")
	}
	w := stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			return fail(err)
		}
		defer f.Close()
		w = f
	}
	if err := scan.Write(w, res.Manifest); err != nil {
		return fail(err)
	}
	return 0
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "merge" {
		return runMerge(args[1:], stdout, stderr)
	}
	if len(args) == 0 || (args[0] != "scan" && args[0] != "install") {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cmd := args[0]
	fl := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	label := fl.String("label", "", "")
	loose := fl.Bool("loose", false, "")
	out := fl.String("o", "", "")
	mf := fl.String("m", "", "")
	want := 1
	if cmd == "install" {
		want = 2
	}
	if err := fl.Parse(args[1:]); err != nil || fl.NArg() != want {
		fmt.Fprint(stderr, usage)
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "cork-install:", err)
		return 1
	}
	disc := os.DirFS(fl.Arg(0))

	var m *manifest.Manifest
	if cmd == "install" && *mf != "" {
		f, err := os.Open(*mf)
		if err != nil {
			return fail(err)
		}
		m, err = manifest.Parse(f)
		f.Close()
		if err != nil {
			return fail(err)
		}
	} else {
		res, err := scan.Scan(disc, scan.Options{Label: *label, ForceLoose: *loose})
		if err != nil {
			return fail(err)
		}
		fmt.Fprintln(stderr, "family:", res.Family)
		for _, n := range res.Notes {
			fmt.Fprintln(stderr, "note:", n)
		}
		if res.Manifest == nil {
			return 3
		}
		m = res.Manifest
	}

	if cmd == "scan" {
		w := stdout
		if *out != "" {
			f, err := os.Create(*out)
			if err != nil {
				return fail(err)
			}
			defer f.Close()
			w = f
		}
		if err := scan.Write(w, m); err != nil {
			return fail(err)
		}
		return 0
	}

	res, err := cinstall.Replay(m, cinstall.Options{Discs: []fs.FS{disc}}, dirWriter(fl.Arg(1)))
	if err != nil {
		return fail(err)
	}
	for _, d := range res.Dirs {
		if err := os.MkdirAll(filepath.Join(fl.Arg(1), filepath.FromSlash(d)), 0o755); err != nil {
			return fail(err)
		}
	}
	for _, w := range res.Warnings {
		fmt.Fprintln(stderr, "warning:", w)
	}
	fmt.Fprintf(stderr, "installed %d files to %s\n", len(res.Files), fl.Arg(1))
	return 0
}

// dirWriter writes the output tree under a directory.
type dirWriter string

func (d dirWriter) WriteFile(p string, r io.Reader) error {
	rel := filepath.FromSlash(p)
	if !filepath.IsLocal(rel) {
		return fmt.Errorf("refusing path %q", p)
	}
	dst := filepath.Join(string(d), rel)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, r); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
