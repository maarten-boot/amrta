// SPDX-License-Identifier: MIT

package repo

import (
	"os"
	"sync"
)

// fileCache keeps recently used pack files open for reads. Sealed packs are
// immutable, so a cached handle never goes stale. Handles are reference
// counted: an evicted file is closed when its last reader releases it.
type fileCache struct {
	mu    sync.Mutex
	max   int
	files map[uint32]*cachedFile
	order []uint32 // FIFO eviction
}

type cachedFile struct {
	f       *os.File
	refs    int
	evicted bool
}

func newFileCache(n int) *fileCache {
	return &fileCache{max: n, files: map[uint32]*cachedFile{}}
}

// open returns the file for pack num and a release function to call when done.
func (c *fileCache) open(num uint32, path string) (*os.File, func(), error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cf, ok := c.files[num]
	if !ok {
		f, err := os.Open(path) //nolint:gosec // path inside the repository
		if err != nil {
			return nil, nil, err
		}
		if len(c.order) >= c.max {
			c.evictLocked(c.order[0])
		}
		cf = &cachedFile{f: f}
		c.files[num] = cf
		c.order = append(c.order, num)
	}
	cf.refs++
	return cf.f, func() { c.release(cf) }, nil
}

func (c *fileCache) evictLocked(num uint32) {
	cf := c.files[num]
	delete(c.files, num)
	for i, n := range c.order {
		if n == num {
			c.order = append(c.order[:i], c.order[i+1:]...)
			break
		}
	}
	cf.evicted = true
	if cf.refs == 0 {
		_ = cf.f.Close()
	}
}

func (c *fileCache) release(cf *cachedFile) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cf.refs--
	if cf.evicted && cf.refs == 0 {
		_ = cf.f.Close()
	}
}

func (c *fileCache) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, num := range append([]uint32(nil), c.order...) {
		c.evictLocked(num)
	}
}
