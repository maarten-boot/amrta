// SPDX-License-Identifier: MIT

package restore

import (
	"bytes"
	"fmt"
	"os"
	"runtime"
	"sync"
	"syscall"

	"github.com/maarten-boot/amrta/internal/compress"
	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/format"
	"github.com/maarten-boot/amrta/internal/hash"
	"github.com/maarten-boot/amrta/internal/pack"
)

// BatchSource is a Source that reads many blocks at once in storage order
// (ADR-0007 R-4): the repository sorts by pack and offset, the M4 server
// will use ranged reads. fn gets each block once; an ID not stored gets an
// error. Blobs passed to fn may be kept.
type BatchSource interface {
	Source
	GetBatch(ids []crypt.BlockID, fn func(id crypt.BlockID, blob []byte, t pack.Type, err error) error) error
}

// Batch limits: chunk data and open files per batch (variables for tests).
var (
	batchBytes uint64 = 64 << 20
	batchFiles        = 512
)

// fileJob restores (or verifies) the content of one file: chunks arrive in
// storage order and are written in place; the file key is computed through
// a reorder buffer that feeds the hasher in chunk order.
type fileJob struct {
	r       *runner
	content *format.Entry // chunks, holes, size, file key
	meta    *format.Entry // metadata to apply (differs for a link member)
	p, sp   string
	dir     *pdir
	f       *os.File // nil when verifying
	offs    []uint64 // file offset of each chunk

	mu     sync.Mutex
	left   int
	next   int
	parked map[int][]byte
	h      *hash.Hasher
	whole  bool // every chunk is checked, so the file key can be
	err    error
}

// use is one place a fetched chunk goes.
type use struct {
	job *fileJob
	idx int
}

// file restores (or verifies) the content of e (or, for a link member, of
// head c) into p, which does not exist. Chunks are queued for the fetch
// pipeline; metadata is applied when the last one is written. d is held
// until then.
func (r *runner) file(c, e *format.Entry, p, sp string, d *pdir) error {
	if !r.fetch {
		return r.meta(e, p, sp) // dry run: meta is a no-op too
	}
	j := &fileJob{r: r, content: c, meta: e, p: p, sp: sp, dir: d, h: hash.New(), whole: true}
	if r.write {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // path built from validated names under target
		if err != nil {
			return err
		}
		j.f = f
	}
	j.offs = make([]uint64, len(c.Chunks))
	var off uint64
	holes := c.Holes
	var queue []int
	for i, ch := range c.Chunks {
		for len(holes) > 0 && holes[0].Off == off {
			off += holes[0].Len
			holes = holes[1:]
		}
		j.offs[i] = off
		off += ch.Key.Len
		if !r.write && !r.o.selected(ch.ID) {
			j.whole = false
			continue
		}
		queue = append(queue, i)
	}
	j.left = len(queue)
	d.hold()
	if j.left == 0 {
		j.finish()
		return nil
	}
	for _, i := range queue {
		r.pipe.add(use{j, i}, c.Chunks[i].Key.Len)
	}
	return nil
}

// put takes chunk idx (or its error) for the job.
func (j *fileJob) put(idx int, data []byte, err error) {
	if err == nil && j.f != nil {
		_, err = j.f.WriteAt(data, int64(j.offs[idx])) //nolint:gosec // offset ≤ entry size
	}
	j.mu.Lock()
	switch {
	case err != nil:
		if j.err == nil {
			j.err = err
		}
		j.whole, j.parked = false, nil
	case j.whole:
		j.r.addBytes(uint64(len(data)))
		if idx != j.next {
			if j.parked == nil {
				j.parked = map[int][]byte{}
			}
			j.parked[idx] = bytes.Clone(data)
			break
		}
		_, _ = j.h.Write(data)
		j.next++
		for b, ok := j.parked[j.next]; ok; b, ok = j.parked[j.next] {
			_, _ = j.h.Write(b)
			delete(j.parked, j.next)
			j.next++
		}
	default:
		j.r.addBytes(uint64(len(data)))
	}
	j.left--
	last := j.left == 0
	j.mu.Unlock()
	if last {
		j.finish()
	}
}

func (j *fileJob) finish() {
	c, err := j.content, j.err
	if err == nil && j.whole && j.h.Key() != c.FileKey && (len(c.Chunks) != 0 || !c.FileKey.IsZero()) {
		err = fmt.Errorf("%w: file key mismatch", ErrIntegrity)
	}
	if j.f != nil {
		if err == nil {
			err = j.f.Truncate(int64(c.Size)) //nolint:gosec // size from a validated entry
		}
		if cerr := j.f.Close(); err == nil {
			err = cerr
		}
	}
	if err == nil {
		err = j.r.meta(j.meta, j.p, j.sp)
	}
	if err != nil {
		j.r.fail(j.sp, err)
	}
	j.dir.done()
}

// pipeline batches chunk uses from the planner and restores them on
// workers: fetch in storage order, decrypt, decompress, check, write.
type pipeline struct {
	r       *runner
	cur     []use
	curN    uint64
	files   map[*fileJob]struct{}
	batches chan []use
	work    chan fetched
	fetch   sync.WaitGroup
	workers sync.WaitGroup
}

type fetched struct {
	id   crypt.BlockID
	blob []byte
	t    pack.Type
	err  error
	uses []use
}

func newPipeline(r *runner) *pipeline {
	n := r.o.Workers
	if n <= 0 {
		n = runtime.GOMAXPROCS(0)
	}
	p := &pipeline{r: r, files: map[*fileJob]struct{}{}, batches: make(chan []use, 1), work: make(chan fetched, 2*n)}
	p.fetch.Go(p.fetcher)
	for range n {
		p.workers.Go(p.worker)
	}
	return p
}

// add queues one chunk use (planner only).
func (p *pipeline) add(u use, n uint64) {
	p.cur = append(p.cur, u)
	p.curN += n
	p.files[u.job] = struct{}{}
	if p.curN >= batchBytes || len(p.files) >= batchFiles {
		p.flush()
	}
}

func (p *pipeline) flush() {
	if len(p.cur) > 0 {
		p.batches <- p.cur
	}
	p.cur, p.curN, p.files = nil, 0, map[*fileJob]struct{}{}
}

// close sends the last batch and waits until every queued chunk is done.
func (p *pipeline) close() {
	p.flush()
	close(p.batches)
	p.fetch.Wait()
	close(p.work)
	p.workers.Wait()
}

func (p *pipeline) fetcher() {
	for b := range p.batches {
		p.run(b)
	}
}

// run fetches one batch: each block once, however often it is used.
func (p *pipeline) run(b []use) {
	byID := map[crypt.BlockID][]use{}
	var ids []crypt.BlockID
	for _, u := range b {
		id := u.job.content.Chunks[u.idx].ID
		if _, ok := byID[id]; !ok {
			ids = append(ids, id)
		}
		byID[id] = append(byID[id], u)
	}
	fn := func(id crypt.BlockID, blob []byte, t pack.Type, err error) error {
		uses, ok := byID[id]
		if !ok {
			return nil
		}
		delete(byID, id)
		if cerr := p.r.ctx.Err(); cerr != nil {
			err = cerr
		}
		p.work <- fetched{id: id, blob: blob, t: t, err: err, uses: uses}
		return p.r.ctx.Err()
	}
	var err error
	if bs, ok := p.r.src.(BatchSource); ok {
		err = bs.GetBatch(ids, fn)
	} else {
		for _, id := range ids {
			blob, t, gerr := p.r.src.Get(id)
			if err = fn(id, blob, t, gerr); err != nil {
				break
			}
		}
	}
	for id, uses := range byID { // not delivered: stopped early or source misbehaved
		if err == nil {
			err = fmt.Errorf("block %s not returned by source", id)
		}
		p.work <- fetched{id: id, err: err, uses: uses}
	}
}

func (p *pipeline) worker() {
	var buf, plain []byte
	for f := range p.work {
		err := f.err
		var data []byte
		if err == nil {
			data, buf, plain, err = decodeChunk(&p.r.o, f.uses[0].job.content.Chunks[f.uses[0].idx], f.blob, f.t, buf, plain)
		}
		for _, u := range f.uses {
			u.job.put(u.idx, data, err)
		}
	}
}

// decodeChunk opens, decompresses and checks one chunk (S-4.7), reusing
// buf and plain; data aliases plain.
func decodeChunk(o *Options, c format.ChunkRef, blob []byte, t pack.Type, buf, plain []byte) (data, buf2, plain2 []byte, err error) {
	if t != pack.TypeChunk {
		return nil, buf, plain, fmt.Errorf("%w: block %s is type %d", ErrIntegrity, c.ID, t)
	}
	var alg compress.Algorithm
	switch c.Mode {
	case crypt.Full:
		buf, alg, err = o.Keys.OpenTo(buf[:0], c.ID, blob)
	case crypt.Shared:
		buf, alg, err = crypt.OpenSharedTo(buf[:0], c.Key, o.GroupSecret, c.ID, blob)
	default:
		err = fmt.Errorf("%w: chunk mode %v", ErrIntegrity, c.Mode)
	}
	if err != nil {
		return nil, buf, plain, fmt.Errorf("chunk %s: %w", c.ID, err)
	}
	if c.Key.Len > compress.MaxSize {
		return nil, buf, plain, fmt.Errorf("%w: chunk length %d", ErrIntegrity, c.Key.Len)
	}
	plain, err = compress.Decompress(plain[:0], buf, alg, int(c.Key.Len))
	if err != nil {
		return nil, buf, plain, fmt.Errorf("chunk %s: %w", c.ID, err)
	}
	if hash.Sum(plain) != c.Key {
		return nil, buf, plain, fmt.Errorf("%w: chunk %s content key mismatch", ErrIntegrity, c.ID)
	}
	return plain, buf, plain, nil
}
