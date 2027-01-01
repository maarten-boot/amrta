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
	"golang.org/x/sys/unix"
)

// fileTask is one regular file. pending counts the reader's hold plus one
// per chunk in flight; whoever drops it to zero finishes the file.
type fileTask struct {
	dir     *dirNode
	it      *item
	path    string
	size    int64
	blocks  int64 // 512-byte blocks allocated: fewer than size means holes
	class   classify.Class
	holes   []format.Extent
	dev     uint64 // from fstat of the attempt that was kept
	ino     uint64
	mtime   int64
	ctime   int64
	changed bool        // still changing after all retries (warning)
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
	if f.changed {
		e.entryWarning(f.path, errors.New("changed during read; stored as last read"))
	}
	ent.MtimeNs, ent.CtimeNs = f.mtime, f.ctime
	ent.Class, ent.Size, ent.FileKey, ent.Holes = f.class, f.read, f.key, f.holes
	for _, h := range f.holes {
		ent.Size += h.Len
	}
	ent.Chunks = make([]format.ChunkRef, len(f.jobs))
	for i, j := range f.jobs {
		ent.Chunks[i] = j.ref
	}
	if !f.changed {
		e.cachePut(f.path, f.dev, f.ino, int64(ent.Size), f.mtime, f.ctime, //nolint:gosec // size from fstat
			&content{class: ent.Class, key: ent.FileKey, chunks: ent.Chunks, holes: ent.Holes})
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
		} else if err := e.readRetry(f, rb); err != nil {
			f.setErr(err)
		}
		f.done()
	}
}

// readRetry reads f until size, mtime and ctime stay the same during a
// read, at most 1 + Retries times; then the last read is kept with a warning
// (S-1.10, ADR-0007 C-1). Chunks of discarded attempts stay stored.
func (e *engine) readRetry(f *fileTask, rb *readerBufs) error {
	for attempt := 0; ; attempt++ {
		f.jobs, f.read, f.holes = nil, 0, nil // jobs in flight still count in pending
		changed, err := e.readFile(f, rb)
		if err != nil || !changed {
			return err
		}
		if attempt >= e.o.Retries {
			f.changed = true
			return nil
		}
	}
}

// fileState is what must not change while a file is read.
type fileState struct{ size, mtime, ctime int64 }

func fstate(fd *os.File) (fileState, *unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(fd.Fd()), &st); err != nil { //nolint:gosec // fd fits int
		return fileState{}, nil, err
	}
	return fileState{st.Size, st.Mtim.Nano(), st.Ctim.Nano()}, &st, nil
}

// afterRead is a test hook, called between reading a file and checking it
// for changes.
var afterRead func(path string)

// readFile reads and queues f once; changed reports whether the file
// changed meanwhile.
func (e *engine) readFile(f *fileTask, rb *readerBufs) (changed bool, err error) {
	fd, err := openNoATime(f.path)
	if err != nil {
		return false, err
	}
	defer func() { _ = fd.Close() }()
	before, st, err := fstate(fd)
	if err != nil {
		return false, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return false, errors.New("no longer a regular file")
	}
	f.size, f.blocks, f.mtime, f.ctime = before.size, st.Blocks, before.mtime, before.ctime
	f.dev, f.ino = st.Dev, st.Ino
	if err := e.readData(f, rb, fd); err != nil {
		return false, err
	}
	if afterRead != nil {
		afterRead(f.path)
	}
	after, _, err := fstate(fd)
	if err != nil {
		return false, err
	}
	return after != before || (f.holes == nil && f.read != uint64(before.size)), nil //nolint:gosec // size ≥ 0
}

func (e *engine) readData(f *fileTask, rb *readerBufs, fd *os.File) error {
	regions, err := e.dataRegions(f, fd)
	if err != nil {
		return err
	}
	var sampleOff int64
	if len(regions) > 0 {
		sampleOff = int64(regions[0].Off) //nolint:gosec // offsets come from lseek (int64)
	}
	n, err := fd.ReadAt(rb.sample, sampleOff)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	f.class = classify.Classify(rb.sample[:n])
	params := e.o.Config.Default.Params()
	if f.class == classify.Compressed {
		params = e.o.Config.Compressed.Params()
	}
	buf, ok := rb.split[params.Max]
	if !ok {
		buf = make([]byte, chunker.BufferSize(params.Max))
		rb.split[params.Max] = buf
	}
	h := hash.New()
	if regions == nil { // not sparse: read to EOF, whatever the size is now
		_, err = e.chunkRegion(f, fd, params, buf, h)
	} else {
		for _, r := range regions {
			var got uint64
			sec := io.NewSectionReader(fd, int64(r.Off), int64(r.Len)) //nolint:gosec // as above
			if got, err = e.chunkRegion(f, sec, params, buf, h); err != nil {
				break
			}
			if got != r.Len {
				err = errors.New("file shrank during read")
				break
			}
		}
	}
	if err != nil {
		return err
	}
	f.key = h.Key()
	return nil
}

// chunkRegion cuts r into chunks and queues them; it returns the bytes read.
func (e *engine) chunkRegion(f *fileTask, r io.Reader, params chunker.Params, buf []byte, h *hash.Hasher) (uint64, error) {
	sp, err := chunker.NewBuffered(r, params, buf)
	if err != nil {
		return 0, err
	}
	var n uint64
	for {
		c, err := sp.Next()
		if errors.Is(err, io.EOF) {
			return n, nil
		}
		if err != nil {
			return n, err
		}
		if e.ctx.Err() != nil {
			return n, e.ctx.Err()
		}
		_, _ = h.Write(c.Data)
		n += uint64(len(c.Data))
		f.read += uint64(len(c.Data))
		e.budget.acquire(int64(len(c.Data)))
		j := &chunkJob{file: f, class: f.class, data: append(getBuf(len(c.Data)), c.Data...)}
		f.jobs = append(f.jobs, j)
		f.pending.Add(1)
		e.jobs <- j
	}
}

// dataRegions maps the data regions of a sparse file with SEEK_DATA /
// SEEK_HOLE and records the holes in f (ADR-0007 M-4). It returns nil for
// a file without holes (fewer allocated blocks than its size is the cheap
// test), which is then read to EOF.
func (e *engine) dataRegions(f *fileTask, fd *os.File) ([]format.Extent, error) {
	if f.size == 0 || f.blocks*512 >= f.size {
		return nil, nil
	}
	var data []format.Extent
	size, off := f.size, int64(0)
	for off < size {
		start, err := unix.Seek(int(fd.Fd()), off, unix.SEEK_DATA) //nolint:gosec // fd fits int
		if errors.Is(err, unix.ENXIO) {
			break // only a hole up to EOF
		}
		if errors.Is(err, unix.EINVAL) || unsupported(err) {
			return nil, nil // no hole support: read as plain data
		}
		if err != nil {
			return nil, err
		}
		if start >= size {
			break
		}
		end, err := unix.Seek(int(fd.Fd()), start, unix.SEEK_HOLE) //nolint:gosec // as above
		if err != nil {
			return nil, err
		}
		end = min(end, size)
		data = append(data, format.Extent{Off: uint64(start), Len: uint64(end - start)}) //nolint:gosec // 0 ≤ start < end
		off = end
	}
	var pos uint64
	for _, d := range data {
		if d.Off > pos {
			f.holes = append(f.holes, format.Extent{Off: pos, Len: d.Off - pos})
		}
		pos = d.Off + d.Len
	}
	if uint64(size) > pos { //nolint:gosec // size > 0
		f.holes = append(f.holes, format.Extent{Off: pos, Len: uint64(size) - pos}) //nolint:gosec // as above
	}
	if len(f.holes) == 0 {
		return nil, nil // allocated fewer blocks for another reason (compression, inline data)
	}
	if data == nil {
		data = []format.Extent{} // all hole: nothing to read, but not "read to EOF"
	}
	return data, nil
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
