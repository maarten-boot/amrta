// SPDX-License-Identifier: MIT

package index

import (
	"bytes"
	"slices"
	"sync"
)

// counter hands out increasing pack numbers.
type counter struct {
	mu   sync.Mutex
	next uint32
}

func (c *counter) set(n uint32) {
	c.mu.Lock()
	c.next = n
	c.mu.Unlock()
}

func (c *counter) take() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.next
	c.next++
	return n
}

// atLeast raises the counter to n if lower and returns the new value.
func (c *counter) atLeast(n uint32) uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.next < n {
		c.next = n
	}
	return c.next
}

func sortRefs(rs []SnapshotRef) {
	slices.SortFunc(rs, func(a, b SnapshotRef) int {
		switch {
		case a.TimeNs < b.TimeNs:
			return -1
		case a.TimeNs > b.TimeNs:
			return 1
		}
		if c := bytes.Compare(a.Client[:], b.Client[:]); c != 0 {
			return c
		}
		return bytes.Compare(a.ID[:], b.ID[:])
	})
}
