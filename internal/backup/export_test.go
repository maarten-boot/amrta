// SPDX-License-Identifier: MIT

package backup

// SetDefaultSkips replaces the W-1 skip list for a test; the returned func
// restores it.
func SetDefaultSkips(p []string) func() {
	old := defaultSkips
	defaultSkips = p
	return func() { defaultSkips = old }
}

// SetAfterRead installs the change-during-read test hook.
func SetAfterRead(fn func(path string)) func() {
	afterRead = fn
	return func() { afterRead = nil }
}
