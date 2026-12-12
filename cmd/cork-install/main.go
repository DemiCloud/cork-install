// SPDX-License-Identifier: LGPL-2.1-or-later

// Command cork-install drafts manifests from disc contents.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/DemiCloud/cork-install/scan"
)

const usage = `cork-install: draft a manifest from a disc

usage: cork-install scan [-label L] [-loose] [-o FILE] DIR

  -label L  volume label
  -loose    draft a loose manifest even without an InstallShield script
  -o FILE   write the manifest to FILE (default stdout)
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "scan" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	fl := flag.NewFlagSet("scan", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	label := fl.String("label", "", "")
	loose := fl.Bool("loose", false, "")
	out := fl.String("o", "", "")
	if err := fl.Parse(args[1:]); err != nil || fl.NArg() != 1 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	res, err := scan.Scan(os.DirFS(fl.Arg(0)), scan.Options{Label: *label, ForceLoose: *loose})
	if err != nil {
		fmt.Fprintln(stderr, "cork-install:", err)
		return 1
	}
	fmt.Fprintln(stderr, "family:", res.Family)
	for _, n := range res.Notes {
		fmt.Fprintln(stderr, "note:", n)
	}
	if res.Manifest == nil {
		return 3
	}
	w := stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			fmt.Fprintln(stderr, "cork-install:", err)
			return 1
		}
		defer f.Close()
		w = f
	}
	if err := scan.Write(w, res.Manifest); err != nil {
		fmt.Fprintln(stderr, "cork-install:", err)
		return 1
	}
	return 0
}
