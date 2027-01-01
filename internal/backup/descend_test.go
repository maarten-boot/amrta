// SPDX-License-Identifier: MIT

package backup

import (
	"syscall"
	"testing"
)

// T-153 → S-1.3: one file system by default (ADR-0007 W-3); start points and
// --cross-file-systems descend, virtual file systems never (W-1).
func TestDescend(t *testing.T) {
	e := &engine{}
	d := &dirNode{dev: 7}
	same, other := &syscall.Stat_t{Dev: 7}, &syscall.Stat_t{Dev: 8}
	cases := []struct {
		name         string
		path         string
		st           *syscall.Stat_t
		start, cross bool
		want         bool
	}{
		{"same fs", "/a", same, false, false, true},
		{"other fs", "/a", other, false, false, false},
		{"other fs crossed", "/a", other, false, true, true},
		{"start point", "/a", other, true, false, true},
		{"virtual", "/proc", same, false, true, false},
		{"virtual start point", "/proc", same, true, false, true},
	}
	for _, c := range cases {
		e.o.CrossFS = c.cross
		if got := e.descend(d, c.path, c.st, c.start); got != c.want {
			t.Errorf("%s: descend = %v, want %v", c.name, got, c.want)
		}
	}
}
