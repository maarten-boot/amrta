// SPDX-License-Identifier: MIT

package backup

import (
	"bytes"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/maarten-boot/amrta/internal/cache"
	"github.com/maarten-boot/amrta/internal/classify"
	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/format"
	"github.com/maarten-boot/amrta/internal/hash"
	"github.com/maarten-boot/amrta/internal/restore"
)

// Parent is an earlier snapshot used when the cache has no entry for a path
// (S-5.2, ADR-0007 K-1).
type Parent struct {
	Src  restore.Source
	Root crypt.BlockID // root tree of the parent snapshot
}

// content is what a file's entry takes from the cache or the parent.
type content struct {
	class  classify.Class
	key    hash.Key
	chunks []format.ChunkRef
	holes  []format.Extent
	size   uint64
}

// hitTask is a file whose content is known unless a chunk went missing.
type hitTask struct {
	dir  *dirNode
	it   *item
	path string
	st   *syscall.Stat_t
	c    content
}

// known returns the content of an unchanged file from the cache, else from
// the parent snapshot, or nil. Walker only.
func (e *engine) known(d *dirNode, path, name string, st *syscall.Stat_t) *content {
	if e.o.Cache != nil {
		if ce := e.o.Cache.Lookup(path); ce != nil && ce.Matches(st.Dev, st.Ino, st.Size, st.Mtim.Nano(), st.Ctim.Nano()) {
			return &content{class: ce.Class, key: ce.FileKey, chunks: ce.Chunks, holes: ce.Holes, size: uint64(ce.Size)} //nolint:gosec // size ≥ 0
		}
	}
	if e.o.Parent == nil {
		return nil
	}
	pe := e.parentEntry(d, name)
	if pe == nil || pe.Type != format.TypeFile || (pe.LinkID != 0 && !pe.LinkHead) ||
		pe.Size != uint64(st.Size) || pe.MtimeNs != st.Mtim.Nano() || pe.CtimeNs != st.Ctim.Nano() { //nolint:gosec // size ≥ 0
		return nil
	}
	for _, c := range pe.Chunks {
		if c.Mode != e.o.Mode {
			return nil // stored in another privacy mode: store again
		}
	}
	return &content{class: pe.Class, key: pe.FileKey, chunks: pe.Chunks, holes: pe.Holes, size: pe.Size}
}

// parentEntry returns the entry name in the parent snapshot's copy of d, or
// nil. Trees are loaded once per dir, when first needed. Walker only.
func (e *engine) parentEntry(d *dirNode, name string) *format.Entry {
	if !d.ptreeLoaded {
		d.ptreeLoaded = true
		var id crypt.BlockID
		if d.parent == nil {
			id = e.o.Parent.Root
		} else if pe := e.parentEntry(d.parent, filepath.Base(d.path)); pe != nil && pe.Type == format.TypeDir {
			id = pe.Subtree
		}
		if id != (crypt.BlockID{}) {
			d.ptree, _ = restore.LoadTree(e.o.Parent.Src, e.o.Keys, id) // unreadable: no parent here
		}
	}
	if d.ptree == nil {
		return nil
	}
	ents := d.ptree.Entries
	i, ok := slices.BinarySearchFunc(ents, []byte(name), func(a format.Entry, n []byte) int { return bytes.Compare(a.Name, n) })
	if !ok {
		return nil
	}
	return &ents[i]
}

// Hit batches: bounded so that a dir waits at most this many files.
const (
	hitBatchFiles = 512
	hitBatchIDs   = 8192
)

// hitter checks hits in batches (one Missing query per batch, S-5.3):
// files with every chunk still stored are done without reading; others go to
// the readers.
func (e *engine) hitter() {
	for t := range e.hits {
		batch, ids := []*hitTask{t}, len(t.c.chunks)
	fill:
		for len(batch) < hitBatchFiles && ids < hitBatchIDs {
			select {
			case t, ok := <-e.hits:
				if !ok {
					break fill
				}
				batch = append(batch, t)
				ids += len(t.c.chunks)
			default:
				break fill
			}
		}
		e.checkHits(batch)
	}
}

func (e *engine) checkHits(batch []*hitTask) {
	var ids []crypt.BlockID
	for _, t := range batch {
		for _, c := range t.c.chunks {
			ids = append(ids, c.ID)
		}
	}
	slices.SortFunc(ids, func(a, b crypt.BlockID) int { return bytes.Compare(a[:], b[:]) })
	ids = slices.Compact(ids)
	var gone map[crypt.BlockID]bool
	if e.ctx.Err() == nil && len(ids) > 0 {
		miss, err := e.store.Missing(ids)
		if err != nil {
			e.fail(err)
		}
		gone = make(map[crypt.BlockID]bool, len(miss))
		for _, id := range miss {
			gone[id] = true
		}
	}
	for _, t := range batch {
		if e.ctx.Err() != nil {
			t.it.failed = true
			t.dir.done()
			continue
		}
		if slices.ContainsFunc(t.c.chunks, func(c format.ChunkRef) bool { return gone[c.ID] }) {
			e.read(t.dir, t.it, t.path, t.st) // chunk lost (GC, crash): read again
			continue
		}
		e.applyHit(t)
	}
}

func (e *engine) applyHit(t *hitTask) {
	ent := &t.it.ent
	ent.Class, ent.FileKey, ent.Chunks, ent.Holes, ent.Size = t.c.class, t.c.key, t.c.chunks, t.c.holes, t.c.size
	for _, c := range t.c.chunks {
		e.addRef(c.ID)
	}
	e.stats.bytes.Add(t.c.key.Len)
	e.stats.cached.Add(1)
	e.cachePut(t.path, t.st.Dev, t.st.Ino, t.st.Size, t.st.Mtim.Nano(), t.st.Ctim.Nano(), &t.c)
	t.dir.done()
}

// racyWindow: a file modified this close to the backup start may change
// again within the same timestamp tick without changing mtime, so it is not
// cached (ADR-0007 K-1).
const racyWindowNs = int64(1e9)

func (e *engine) cachePut(path string, dev, ino uint64, size, mtime, ctime int64, c *content) {
	if e.o.Cache == nil || mtime >= e.startNs-racyWindowNs || ctime >= e.startNs-racyWindowNs {
		return
	}
	err := e.o.Cache.Put(path, &cache.Entry{
		Dev: dev, Ino: ino, Size: size, MtimeNs: mtime, CtimeNs: ctime,
		Class: c.class, FileKey: c.key, Chunks: c.chunks, Holes: c.holes,
	})
	if err != nil {
		e.cacheErr(err)
	}
}

// cacheErr reports the first cache failure as a warning; the backup is
// unaffected.
func (e *engine) cacheErr(err error) {
	if e.cacheFailed.CompareAndSwap(false, true) {
		e.entryWarning("(cache)", err)
	}
}
