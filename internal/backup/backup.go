// SPDX-License-Identifier: MIT

// Package backup writes a snapshot of local paths into a store (ADR-0006
// P-10, P-11, ADR-0007): regular files, directories, symlinks, FIFOs,
// sockets and device nodes with their metadata, walker rules (default skips,
// excludes, ignore files, CACHEDIR.TAG, one file system).
package backup

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maarten-boot/amrta/internal/cache"
	"github.com/maarten-boot/amrta/internal/compress"
	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/format"
	"github.com/maarten-boot/amrta/internal/match"
	"github.com/maarten-boot/amrta/internal/object"
	"github.com/maarten-boot/amrta/internal/pack"
	"github.com/maarten-boot/amrta/internal/refset"
	"github.com/maarten-boot/amrta/internal/repo"
)

// Store is where blocks go: the local repository now, the server in M4.
type Store interface {
	Put(id crypt.BlockID, t pack.Type, blob []byte) (added bool, err error)
	Missing(ids []crypt.BlockID) ([]crypt.BlockID, error)
	AddSnapshot(client repo.ClientID, t time.Time, id, refList crypt.BlockID) error
}

// Options configure Run.
type Options struct {
	Keys        *crypt.Keys
	Config      *format.Config
	Mode        crypt.Mode // chunk privacy mode: crypt.Full (default) or crypt.Shared
	GroupSecret []byte     // shared mode only; nil = server-wide (ADR-0004 A-3)
	Paths       []string   // absolute start points
	Hostname    string
	Tags        []string
	Program     string // writer version, recorded in the snapshot
	Readers     int    // file readers (default 2)
	Workers     int    // hash/compress/seal workers (default GOMAXPROCS)
	MaxInFlight int64  // bytes of chunk data in flight (default 256 MiB)
	// Atime records access times. Off by default: reading during backup
	// changes atime, so every snapshot would get new tree IDs and unchanged
	// directories would no longer deduplicate.
	Atime bool
	Now   func() time.Time

	// Walker rules (ADR-0007 W-1..W-3). Start points are never excluded.
	Excludes      match.Set // patterns, usually with base "/"
	IgnoreFile    string    // per-dir pattern file name, e.g. ".amrtaignore"; "" = none
	ExcludeCaches bool      // skip the contents of dirs with a valid CACHEDIR.TAG
	CrossFS       bool      // descend into other file systems below a start point
	SkipPaths     []string  // absolute paths left out entirely (repository, cache)

	// RunDir is the base dir for the run files of the referenced-ID set,
	// usually the client cache base dir (ADR-0008 Q-3); "" = $TMPDIR.
	RunDir string

	// Cache skips reading unchanged files (S-5.1); nil = none. Parent is
	// consulted when the cache has no entry (S-5.2); nil = none.
	Cache  *cache.Cache
	Parent *Parent

	// Retries is how often a file that changes while read is read again
	// (S-1.10); 0 = default 3, negative = never.
	Retries int
}

// EntryError is one entry that could not be backed up (S-1.11).
type EntryError struct {
	Path string
	Err  error
}

func (e EntryError) Error() string { return e.Path + ": " + e.Err.Error() }

// Result of Run.
type Result struct {
	Snapshot crypt.BlockID
	RefList  crypt.BlockID
	Stats    format.Stats
	Errors   []EntryError // skipped entries; the snapshot is still valid (exit 1)
	Warnings []EntryError // entries stored with something missing, e.g. xattrs (exit 1)
	Cached   uint64       // files taken from the cache or parent without reading
	Pruned   int          // stale cache entries removed
}

type engine struct {
	ctx    context.Context
	cancel context.CancelCauseFunc
	o      Options
	store  Store
	comp   *compress.Compressor // nil when the repo disables compression

	files  chan *fileTask
	hits   chan *hitTask
	jobs   chan *chunkJob
	budget *budget

	stats       struct{ files, dirs, bytes, newChunks, newBytes, errors, cached atomic.Uint64 }
	startNs     int64
	cacheFailed atomic.Bool

	top   []string // start points not inside another (the rest are found by the walk)
	names *names   // walker only
	links *links   // walker only

	mu     sync.Mutex
	ids    *refset.Set     // every referenced block, on disk (ADR-0008 D-2)
	recent []crypt.BlockID // recent-ID cache, recentSlots entries (ADR-0008 Q-4)
	errs   []EntryError
	warns  []EntryError
	rootID crypt.BlockID
}

// Run backs up o.Paths into store and records the snapshot. It returns an
// error only when no snapshot was written (store failure, cancellation, bad
// options); unreadable entries are listed in Result.Errors.
func Run(ctx context.Context, store Store, o Options) (*Result, error) {
	if err := o.defaults(); err != nil {
		return nil, err
	}
	paths, err := cleanPaths(o.Paths)
	if err != nil {
		return nil, err
	}
	o.Paths = paths
	start := o.Now()
	e := &engine{
		o: o, store: store, top: topLevel(paths), recent: make([]crypt.BlockID, recentSlots),
		names: newNames(), links: newLinks(),
	}
	if e.ids, err = refset.New(o.RunDir, refBufIDs, refPartIDs); err != nil {
		return nil, fmt.Errorf("backup: %w", err)
	}
	defer func() { _ = e.ids.Close() }()
	e.ctx, e.cancel = context.WithCancelCause(ctx)
	defer e.cancel(nil)
	if o.Config.Compression == compress.Zstd {
		if e.comp, err = compress.NewCompressor(int(o.Config.ZstdLevel)); err != nil {
			return nil, err
		}
	}
	e.startNs = start.UnixNano()
	e.files = make(chan *fileTask, 256)
	e.hits = make(chan *hitTask, 1024)
	e.jobs = make(chan *chunkJob, 1024) // deep enough for Missing batches; bytes bounded by budget
	e.budget = newBudget(o.MaxInFlight)

	var readers, workers, hitter sync.WaitGroup
	for range o.Workers {
		workers.Go(e.worker)
	}
	for range o.Readers {
		readers.Go(e.reader)
	}
	hitter.Go(e.hitter)
	e.walkRoots()
	close(e.hits)
	hitter.Wait() // may still send misses to the readers
	close(e.files)
	readers.Wait()
	close(e.jobs)
	workers.Wait()

	if err := context.Cause(e.ctx); err != nil {
		return nil, err
	}
	if e.rootID == (crypt.BlockID{}) {
		return nil, errors.New("backup: root tree not written")
	}
	return e.finish(start)
}

func (o *Options) defaults() error {
	if o.Keys == nil || o.Config == nil {
		return errors.New("backup: keys and repo config required")
	}
	if o.Mode == 0 {
		o.Mode = crypt.Full
	}
	if o.Mode != crypt.Full && o.Mode != crypt.Shared {
		return fmt.Errorf("backup: chunk mode %v", o.Mode)
	}
	if o.Readers <= 0 {
		o.Readers = 2
	}
	if o.Workers <= 0 {
		o.Workers = runtime.GOMAXPROCS(0)
	}
	if o.MaxInFlight <= 0 {
		o.MaxInFlight = 256 << 20
	}
	switch {
	case o.Retries == 0:
		o.Retries = 3
	case o.Retries < 0:
		o.Retries = 0
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Hostname == "" {
		o.Hostname, _ = os.Hostname()
	}
	return nil
}

// cleanPaths makes start points absolute and clean, sorted, without
// duplicates. A start point inside another is kept: it overrides excludes,
// default skips and the file system boundary of the outer one.
func cleanPaths(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, errors.New("backup: no paths")
	}
	var out []string
	for _, p := range in {
		if !filepath.IsAbs(p) {
			return nil, fmt.Errorf("backup: path %q is not absolute", p)
		}
		out = append(out, filepath.Clean(p))
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// topLevel returns the sorted start points that are not inside another.
func topLevel(paths []string) []string {
	var keep []string
	for _, p := range paths {
		if len(keep) > 0 && within(p, keep[len(keep)-1]) {
			continue
		}
		keep = append(keep, p)
	}
	return keep
}

func within(p, dir string) bool {
	return dir == "/" || strings.HasPrefix(p, dir+"/")
}

func (e *engine) fail(err error) { e.cancel(err) }

// recentSlots is the size of the recent-ID cache: 2^16 × 32 B = 2 MiB.
const recentSlots = 1 << 16

// Sizes of the on-disk ID set; 0 = refset defaults. Tests make them small.
var refBufIDs, refPartIDs int

func slot(id crypt.BlockID) int { return int(binary.BigEndian.Uint16(id[30:])) }

// addRef records a block the snapshot references. It is called only once
// the block is known to be stored, so the recent-ID cache may skip asking
// the store for it again.
func (e *engine) addRef(id crypt.BlockID) {
	e.mu.Lock()
	e.recent[slot(id)] = id
	e.ids.Add(id)
	e.mu.Unlock()
}

// entryWarning records an entry that was stored incompletely (ADR-0007 C-2).
func (e *engine) entryWarning(path string, err error) {
	e.mu.Lock()
	e.warns = append(e.warns, EntryError{Path: path, Err: err})
	e.mu.Unlock()
}

func (e *engine) entryError(path string, err error) {
	e.stats.errors.Add(1)
	e.mu.Lock()
	e.errs = append(e.errs, EntryError{Path: path, Err: err})
	e.mu.Unlock()
}

// putMeta seals and stores an encoded metadata object.
func (e *engine) putMeta(b []byte, err error) (crypt.BlockID, error) {
	if err != nil {
		return crypt.BlockID{}, err
	}
	id, env := object.SealMeta(e.o.Keys, e.comp, b, nil)
	if _, err := e.store.Put(id, pack.TypeMeta, env); err != nil {
		return crypt.BlockID{}, err
	}
	return id, nil
}

func (e *engine) finish(start time.Time) (*Result, error) {
	res := &Result{Stats: format.Stats{
		Files: e.stats.files.Load(), Dirs: e.stats.dirs.Load(), Bytes: e.stats.bytes.Load(),
		NewChunks: e.stats.newChunks.Load(), NewBytes: e.stats.newBytes.Load(), Errors: e.stats.errors.Load(),
	}, Errors: e.errs, Warnings: e.warns}
	s := format.NewSnapshot()
	s.Hostname, s.Tags, s.Program, s.Root, s.Stats = e.o.Hostname, e.o.Tags, e.o.Program, e.rootID, res.Stats
	for _, p := range e.o.Paths {
		s.Paths = append(s.Paths, []byte(p))
	}
	s.TimeNs = start.UnixNano()
	s.EndNs = max(e.o.Now().UnixNano(), s.TimeNs)
	snapID, err := e.putMeta(format.Marshal(s))
	if err != nil {
		return nil, err
	}
	rlID, _, err := e.ids.Write(e.store, snapID)
	if err != nil {
		return nil, fmt.Errorf("backup: reflist: %w", err)
	}
	client := repo.ClientIDFromPublicKey(e.o.Keys.PublicKey())
	if err := e.store.AddSnapshot(client, start, snapID, rlID); err != nil {
		return nil, err
	}
	res.Snapshot, res.RefList = snapID, rlID
	res.Cached = e.stats.cached.Load()
	if e.o.Cache != nil && !e.cacheFailed.Load() {
		n, err := e.o.Cache.Prune(e.top)
		if err != nil {
			e.cacheErr(err)
		}
		res.Pruned = n
	}
	res.Warnings = e.warns
	return res, nil
}
