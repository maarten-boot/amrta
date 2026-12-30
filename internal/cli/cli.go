// SPDX-License-Identifier: MIT

// Package cli holds the shared command-line skeleton for amrta binaries.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/maarten-boot/amrta/internal/exitcode"
	"github.com/maarten-boot/amrta/internal/version"
)

// Run parses args for program prog and returns an exit code.
// Subcommands are added in later milestones.
func Run(prog string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.SetOutput(stderr)
	showVersion := fs.Bool("version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitcode.OK
		}
		return exitcode.Usage
	}
	if *showVersion {
		if _, err := fmt.Fprintln(stdout, version.String(prog)); err != nil {
			return exitcode.Error
		}
		return exitcode.OK
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return exitcode.Usage
	}
	_, _ = fmt.Fprintf(stderr, "%s: unknown command %q\n", prog, fs.Arg(0))
	return exitcode.Usage
}
