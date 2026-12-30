// SPDX-License-Identifier: MIT

// Package exitcode defines process exit codes (Spec S-11.4).
package exitcode

// Exit codes returned by amrta and amrta-server.
const (
	OK      = 0 // success
	Partial = 1 // finished with warnings (e.g. unreadable files)
	Error   = 2 // failed
	Usage   = 3 // configuration or usage error
)
