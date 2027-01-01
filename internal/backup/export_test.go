// SPDX-License-Identifier: MIT

package backup

// SetDefaultSkips replaces the W-1 skip list for a test; the returned func
// restores it.
func SetDefaultSkips(p []string) func() {
	old := defaultSkips
	defaultSkips = p
	return func() { defaultSkips = old }
}
