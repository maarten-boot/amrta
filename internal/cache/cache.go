// SPDX-License-Identifier: MIT

// Package cache is the client's local file cache (S-5.1, ADR-0007 K-1):
// path → (dev, inode, size, mtime, ctime) → file key, chunk list and holes,
// so unchanged files are not read again. It is local state only: losing it
// is safe (S-5.2), a version mismatch wipes it, and it is not a frozen
// format.
package cache

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/cockroachdb/pebble/v2"
	"github.com/fxamacker/cbor/v2"

	"github.com/maarten-boot/amrta/internal/classify"
	"github.com/maarten-boot/amrta/internal/format"
	"github.com/maarten-boot/amrta/internal/hash"
)

// Version of the value encoding; another version wipes the cache.
const Version = 1

var (
	keyVersion = []byte("\x00version")
	keyGen     = []byte("\x00gen")
)

const pathPrefix = 'p'

// TagName and TagContent mark the cache dir for other backup tools
// (bford.info/cachedir).
const (
	TagName    = "CACHEDIR.TAG"
	TagContent = "Signature: 8a477f597d28d172789f06886806bc55\n# amrta client cache; safe to delete.\n"
)

// Entry is the cached state of one regular file.
type Entry struct {
	Dev     uint64            `cbor:"1,keyasint"`
	Ino     uint64            `cbor:"2,keyasint"`
	Size    int64             `cbor:"3,keyasint"` // logical size incl. holes
	MtimeNs int64             `cbor:"4,keyasint"`
	CtimeNs int64             `cbor:"5,keyasint"`
	Gen     uint64            `cbor:"6,keyasint"` // run that last saw the file
	Class   classify.Class    `cbor:"7,keyasint"`
	FileKey hash.Key          `cbor:"8,keyasint"`
	Chunks  []format.ChunkRef `cbor:"9,keyasint,omitempty"`
	Holes   []format.Extent   `cbor:"10,keyasint,omitempty"`
}

// Matches reports whether the file still has the recorded identity.
func (e *Entry) Matches(dev, ino uint64, size, mtimeNs, ctimeNs int64) bool {
	return e.Dev == dev && e.Ino == ino && e.Size == size && e.MtimeNs == mtimeNs && e.CtimeNs == ctimeNs
}

// Cache is an open cache. Lookup, Put and Flush are safe for concurrent use.
type Cache struct {
	db  *pebble.DB
	pc  *pebble.Cache
	gen uint64

	mu    sync.Mutex
	batch *pebble.Batch
}

const batchBytes = 4 << 20

// Open opens or creates the cache in dir.
func Open(dir string) (*Cache, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("cache: %w", err)
	}
	tag := filepath.Join(dir, TagName)
	if _, err := os.Stat(tag); errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(tag, []byte(TagContent), 0o600); err != nil {
			return nil, fmt.Errorf("cache: %w", err)
		}
	}
	pc := pebble.NewCache(16 << 20)
	db, err := pebble.Open(filepath.Join(dir, "db"), &pebble.Options{Cache: pc, Logger: quietLogger{}})
	if err != nil {
		pc.Unref()
		return nil, fmt.Errorf("cache: open %s: %w", dir, err)
	}
	c := &Cache{db: db, pc: pc}
	if err := c.init(); err != nil {
		_ = c.Close()
		return nil, err
	}
	c.batch = db.NewBatch()
	return c, nil
}

func (c *Cache) get(k []byte) ([]byte, bool, error) {
	v, cl, err := c.db.Get(k)
	if errors.Is(err, pebble.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("cache: %w", err)
	}
	out := bytes.Clone(v)
	_ = cl.Close()
	return out, true, nil
}

func (c *Cache) init() error {
	v, ok, err := c.get(keyVersion)
	if err != nil {
		return err
	}
	if ok && (len(v) != 1 || v[0] != Version) {
		// Another version: start over (a cache is rebuildable).
		if err := c.db.DeleteRange([]byte{0}, []byte{0xff}, pebble.Sync); err != nil {
			return fmt.Errorf("cache: wipe: %w", err)
		}
		ok = false
	}
	if !ok {
		if err := c.db.Set(keyVersion, []byte{Version}, pebble.Sync); err != nil {
			return fmt.Errorf("cache: %w", err)
		}
	}
	g, ok, err := c.get(keyGen)
	if err != nil {
		return err
	}
	if ok && len(g) == 8 {
		c.gen = binary.BigEndian.Uint64(g)
	}
	c.gen++ // this run
	return nil
}

func key(path string) []byte { return append([]byte{pathPrefix}, path...) }

// Lookup returns the entry for path, or nil. An undecodable value counts as
// absent.
func (c *Cache) Lookup(path string) *Entry {
	v, ok, err := c.get(key(path))
	if err != nil || !ok {
		return nil
	}
	var e Entry
	if cbor.Unmarshal(v, &e) != nil {
		return nil
	}
	return &e
}

// Put records path as seen in this run with entry e.
func (c *Cache) Put(path string, e *Entry) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	e.Gen = c.gen
	v, err := cbor.Marshal(e)
	if err != nil {
		return fmt.Errorf("cache: %w", err)
	}
	if err := c.batch.Set(key(path), v, nil); err != nil {
		return fmt.Errorf("cache: %w", err)
	}
	if c.batch.Len() >= batchBytes {
		return c.flushLocked()
	}
	return nil
}

func (c *Cache) flushLocked() error {
	if c.batch.Empty() {
		return nil
	}
	err := c.batch.Commit(pebble.NoSync)
	_ = c.batch.Close()
	c.batch = c.db.NewBatch()
	if err != nil {
		return fmt.Errorf("cache: %w", err)
	}
	return nil
}

// Flush writes pending entries.
func (c *Cache) Flush() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.flushLocked()
}

// KeepRuns is how many runs an entry outside the current roots survives
// without being seen: start points no longer backed up leave no cache
// entries behind forever (Crosscheck I-4).
var KeepRuns uint64 = 30

// genOnly decodes just the generation of an entry.
type genOnly struct {
	Gen uint64 `cbor:"6,keyasint"`
}

// Prune records the run and deletes stale entries: those at or below one of
// roots that this run did not Put, and elsewhere those not seen for
// KeepRuns runs. Undecodable entries go too. Call it only after a complete
// run over roots; it returns the number deleted.
func (c *Cache) Prune(roots []string) (int, error) {
	if err := c.Flush(); err != nil {
		return 0, err
	}
	b := c.db.NewBatch()
	defer func() { _ = b.Close() }()
	it, err := c.db.NewIter(&pebble.IterOptions{LowerBound: []byte{pathPrefix}, UpperBound: []byte{pathPrefix + 1}})
	if err != nil {
		return 0, fmt.Errorf("cache: %w", err)
	}
	n := 0
	for ok := it.First(); ok; ok = it.Next() {
		var e genOnly
		if cbor.Unmarshal(it.Value(), &e) == nil {
			if e.Gen == c.gen {
				continue
			}
			if !below(string(it.Key()[1:]), roots) && e.Gen+KeepRuns >= c.gen {
				continue
			}
		}
		if err := b.Delete(it.Key(), nil); err != nil {
			_ = it.Close()
			return 0, fmt.Errorf("cache: %w", err)
		}
		n++
	}
	if err := it.Close(); err != nil {
		return 0, fmt.Errorf("cache: %w", err)
	}
	var g [8]byte
	binary.BigEndian.PutUint64(g[:], c.gen)
	if err := b.Set(keyGen, g[:], nil); err != nil {
		return 0, fmt.Errorf("cache: %w", err)
	}
	if err := b.Commit(pebble.Sync); err != nil {
		return 0, fmt.Errorf("cache: %w", err)
	}
	c.mu.Lock()
	c.gen++ // a later run on the same open cache is a new generation
	c.mu.Unlock()
	return n, nil
}

// below reports whether p is one of roots or inside one.
func below(p string, roots []string) bool {
	for _, r := range roots {
		if r == "/" || p == r || bytesHasDirPrefix(p, r) {
			return true
		}
	}
	return false
}

func bytesHasDirPrefix(p, dir string) bool {
	return len(p) > len(dir) && p[len(dir)] == '/' && p[:len(dir)] == dir
}

// Close flushes and closes the cache.
func (c *Cache) Close() error {
	var err error
	if c.batch != nil {
		err = c.Flush()
		_ = c.batch.Close()
		c.batch = nil
	}
	if cerr := c.db.Close(); err == nil && cerr != nil {
		err = fmt.Errorf("cache: %w", cerr)
	}
	c.pc.Unref()
	return err
}

type quietLogger struct{}

func (quietLogger) Infof(string, ...any) {}
func (quietLogger) Errorf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "cache: "+format+"\n", args...)
}

func (quietLogger) Fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "cache: fatal: "+format+"\n", args...)
	os.Exit(2)
}
