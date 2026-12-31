// SPDX-License-Identifier: MIT

package backup

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/maarten-boot/amrta/internal/chunker"
	"github.com/maarten-boot/amrta/internal/classify"
	"github.com/maarten-boot/amrta/internal/compress"
	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/format"
	"github.com/maarten-boot/amrta/internal/hash"
	"github.com/maarten-boot/amrta/internal/pack"
)

// fileTask is one regular file. pending counts the reader's hold plus one
// per chunk in flight; whoever drops it to zero finishes the file.
type fileTask struct {
	dir     *dirNode
	it      *item
	path    string
	size    int64
	class   classify.Class
	jobs    []*chunkJob // appended by the reader only
	key     hash.Key    // whole-file key, set by the reader
	read    uint64
	err     atomic.Pointer[error]
	pending atomic.Int64
}

func (f *fileTask) setErr(err error) { f.err.CompareAndSwap(nil, &err) }

func (f *fileTask) done() {
	if f.pending.Add(-1) != 0 {
		return
	}
	e := f.dir.e
	if p := f.err.Load(); p != nil {
		f.it.failed = true
		e.entryError(f.path, *p)
		f.dir.done()
		return
	}
	ent := &f.it.ent
	ent.Class, ent.Size, ent.FileKey = f.class, f.read, f.key
	ent.Chunks = make([]format.ChunkRef, len(f.jobs))
	for i, j := range f.jobs {
		ent.Chunks[i] = j.ref
	}
	e.stats.bytes.Add(f.read)
	f.dir.done()
}

type chunkJob struct {
	file  *fileTask
	data  []byte
	class classify.Class
	ref   format.ChunkRef
}

// readerBufs are reused for every file a reader handles.
type readerBufs struct {
	sample []byte
	split  map[int][]byte // by max chunk size
}

func (e *engine) reader() {
	rb := &readerBufs{sample: make([]byte, classify.SampleSize), split: map[int][]byte{}}
	for f := range e.files {
		f.pending.Store(1)
		if e.ctx.Err() != nil {
			f.setErr(e.ctx.Err())
		} else if err := e.readFile(f, rb); err != nil {
			f.setErr(err)
		}
		f.done()
	}
}

func (e *engine) readFile(f *fileTask, rb *readerBufs) error {
	sample := rb.sample
	fd, err := openNoATime(f.path)
	if err != nil {
		return err
	}
	defer func() { _ = fd.Close() }()
	n, err := fd.ReadAt(sample, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	f.class = classify.Classify(sample[:n])
	params := e.o.Config.Default.Params()
	if f.class == classify.Compressed {
		params = e.o.Config.Compressed.Params()
	}
	buf, ok := rb.split[params.Max]
	if !ok {
		buf = make([]byte, chunker.BufferSize(params.Max))
		rb.split[params.Max] = buf
	}
	sp, err := chunker.NewBuffered(fd, params, buf)
	if err != nil {
		return err
	}
	h := hash.New()
	for {
		c, err := sp.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if e.ctx.Err() != nil {
			return e.ctx.Err()
		}
		_, _ = h.Write(c.Data)
		f.read += uint64(len(c.Data))
		e.budget.acquire(int64(len(c.Data)))
		j := &chunkJob{file: f, class: f.class, data: append(getBuf(len(c.Data)), c.Data...)}
		f.jobs = append(f.jobs, j)
		f.pending.Add(1)
		e.jobs <- j
	}
	f.key = h.Key()
	return nil
}

// openNoATime opens read-only without updating atime when permitted (owner
// or CAP_FOWNER), else normally.
func openNoATime(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOATIME|syscall.O_NOFOLLOW, 0) //nolint:gosec // reading the user's files is the job
	if errors.Is(err, syscall.EPERM) {
		f, err = os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // as above
	}
	return f, err
}

func (e *engine) worker() {
	w := &workerBufs{}
	for j := range e.jobs {
		if e.ctx.Err() == nil {
			if err := e.processChunk(j, w); err != nil {
				e.fail(fmt.Errorf("backup: %s: %w", j.file.path, err))
			}
		}
		n := len(j.data)
		putBuf(j.data)
		j.data = nil
		e.budget.release(int64(n))
		j.file.done()
	}
}

type workerBufs struct{ comp, seal []byte }

// processChunk hashes, dedups, compresses, seals and stores one chunk
// (ADR-0006 P-10).
func (e *engine) processChunk(j *chunkJob, w *workerBufs) error {
	ck := hash.Sum(j.data)
	ref := format.ChunkRef{Key: ck, Mode: e.o.Mode}
	if e.o.Mode == crypt.Full {
		ref.ID = e.o.Keys.FullID(ck)
		miss, err := e.store.Missing([]crypt.BlockID{ref.ID})
		if err != nil {
			return err
		}
		if len(miss) == 0 { // already stored: skip compress and seal
			j.ref = ref
			e.addRef(ref.ID)
			return nil
		}
	}
	payload, alg := j.data, compress.None
	if e.comp != nil && j.class != classify.Compressed {
		w.comp, alg = e.comp.Compress(w.comp[:0], j.data)
		if alg == compress.Zstd {
			payload = w.comp
		}
	}
	var env []byte
	if e.o.Mode == crypt.Full {
		_, env = e.o.Keys.SealFullTo(w.seal[:0], ck, payload, alg)
	} else {
		ref.ID, env = crypt.SealSharedTo(w.seal[:0], ck, e.o.GroupSecret, payload, alg)
	}
	w.seal = env
	added, err := e.store.Put(ref.ID, pack.TypeChunk, env)
	if err != nil {
		return err
	}
	if added {
		e.stats.newChunks.Add(1)
		e.stats.newBytes.Add(uint64(len(env)))
	}
	j.ref = ref
	e.addRef(ref.ID)
	return nil
}

// Chunk buffers by size class, so large and small chunks do not mix.
var bufPools = [...]struct {
	size int
	pool sync.Pool
}{{size: 64 << 10}, {size: 1 << 20}}

func getBuf(n int) []byte {
	for i := range bufPools {
		if n <= bufPools[i].size {
			if b, ok := bufPools[i].pool.Get().(*[]byte); ok {
				return (*b)[:0]
			}
			return make([]byte, 0, bufPools[i].size)
		}
	}
	return make([]byte, 0, n)
}

func putBuf(b []byte) {
	for i := range bufPools {
		if cap(b) == bufPools[i].size {
			b = b[:0]
			bufPools[i].pool.Put(&b)
			return
		}
	}
}

// budget bounds the bytes of chunk data in flight (S-20.6).
type budget struct {
	mu   sync.Mutex
	cond *sync.Cond
	used int64
	max  int64
}

func newBudget(maxBytes int64) *budget {
	b := &budget{max: maxBytes}
	b.cond = sync.NewCond(&b.mu)
	return b
}

func (b *budget) acquire(n int64) {
	b.mu.Lock()
	for b.used > 0 && b.used+n > b.max {
		b.cond.Wait()
	}
	b.used += n
	b.mu.Unlock()
}

func (b *budget) release(n int64) {
	b.mu.Lock()
	b.used -= n
	b.mu.Unlock()
	b.cond.Broadcast()
}
