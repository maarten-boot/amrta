// SPDX-License-Identifier: MIT

// Package version holds build information set at link time.
package version

import (
	"fmt"
	"runtime"
)

// Set via -ldflags "-X github.com/maarten-boot/amrta/internal/version.Version=...".
var (
	Version = "dev"
	Commit  = "unknown"
	Date    = "unknown"
)

// String returns a one-line version description for program name prog.
func String(prog string) string {
	return fmt.Sprintf("%s %s (commit %s, built %s, %s %s/%s)",
		prog, Version, Commit, Date, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}
