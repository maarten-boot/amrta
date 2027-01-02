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

// SetRefSizes makes the on-disk ID set small for a test: buffer and part
// size in IDs.
func SetRefSizes(buf, part int) func() {
	ob, op := refBufIDs, refPartIDs
	refBufIDs, refPartIDs = buf, part
	return func() { refBufIDs, refPartIDs = ob, op }
}

// SetWorkerBatch changes the chunk batch limit for a test.
func SetWorkerBatch(n int) func() {
	old := workerBatch
	workerBatch = n
	return func() { workerBatch = old }
}
