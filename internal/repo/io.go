// SPDX-License-Identifier: MIT

package repo

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"lukechampine.com/blake3"

	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/index"
	"github.com/maarten-boot/amrta/internal/pack"
)

// Put stores a sealed blob under id unless the repository already has it.
// added reports whether it was written. The blob may be reused by the caller
// after Put returns. Blobs are durable only after Flush (or Close).
// Envelopes are checked: chunk records must be full or shared envelopes,
// meta records meta envelopes, and a shared chunk's ID must be BLAKE3 of the
// envelope (anti-poisoning, S-4.6).
func (r *Repo) Put(id pack.ID, t pack.Type, blob []byte) (added bool, err error) {
	if err := validate(id, t, blob); err != nil {
		return false, err
	}
	// Index lookup outside the lock; a commit in between (commitGen moved)
	// forces a second lookup, so a block is never written twice.
	if r.shut.Load() {
		return false, errors.New("repo: closed")
	}
	gen := r.commitGen.Load()
	_, stored, err := r.idx.Get(id)
	if err != nil {
		return false, err
	}
	var full []*packWriter
	defer func() { r.enqueue(full) }() // after unlock: the sealer needs the lock
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.writable(); err != nil {
		return false, err
	}
	if _, ok := r.pending[id]; ok {
		return false, nil
	}
	if !stored && r.commitGen.Load() != gen {
		if _, stored, err = r.idx.Get(id); err != nil {
			return false, err
		}
	}
	if stored {
		return false, nil
	}
	k := t.Kind()
	for attempt := 0; ; attempt++ {
		pw, err := r.writer(k)
		if err != nil {
			return false, err
		}
		_, err = pw.w.Add(id, t, blob)
		if errors.Is(err, pack.ErrFull) && attempt == 0 && pw.w.Len() > 0 {
			full = appendNonNil(full, r.detach(k))
			continue
		}
		if err != nil {
			return false, err
		}
		break
	}
	r.pending[id] = struct{}{}
	if r.writers[k].w.Size() >= r.target {
		full = appendNonNil(full, r.detach(k))
	}
	return true, nil
}

func appendNonNil(l []*packWriter, pw *packWriter) []*packWriter {
	if pw == nil {
		return l
	}
	return append(l, pw)
}

func validate(id pack.ID, t pack.Type, blob []byte) error {
	switch t {
	case pack.TypePlain:
		// Plain objects are named by content (ADR-0006 P-14).
		if blake3.Sum256(blob) != id {
			return fmt.Errorf("%w: plain object ID is not BLAKE3 of its bytes", crypt.ErrID)
		}
		return nil
	case pack.TypeChunk, pack.TypeMeta:
	default:
		return fmt.Errorf("%w: record type %d", pack.ErrFormat, t)
	}
	h, err := crypt.ParseHeader(blob)
	if err != nil {
		return err
	}
	switch {
	case t == pack.TypeMeta && h.Mode != crypt.Meta, t == pack.TypeChunk && h.Mode == crypt.Meta:
		return fmt.Errorf("%w: %v envelope in record type %d", crypt.ErrFormat, h.Mode, t)
	case h.Mode == crypt.Shared:
		return crypt.VerifyShared(id, blob)
	}
	return nil
}

func (r *Repo) writable() error {
	switch {
	case r.closed:
		return errors.New("repo: closed")
	case r.ro:
		return ErrReadOnly
	case r.sealErr != nil:
		return fmt.Errorf("repo: earlier pack write failed: %w", r.sealErr)
	}
	return nil
}

func (r *Repo) writer(k pack.Kind) (*packWriter, error) {
	if pw := r.writers[k]; pw != nil {
		return pw, nil
	}
	f, err := os.CreateTemp(filepath.Join(r.dir, tmpDir), "pack-*")
	if err != nil {
		return nil, fmt.Errorf("repo: %w", err)
	}
	af := newAsyncFile(f)
	w, err := pack.NewUnhashedWriter(af, k)
	if err != nil {
		_, _ = af.finish()
		_ = f.Close()
		_ = os.Remove(f.Name())
		return nil, err
	}
	pw := &packWriter{f: f, af: af, w: w, path: f.Name()}
	r.writers[k] = pw
	return pw, nil
}

// detach takes the open pack of kind k out of service (caller holds mu).
// An empty pack is dropped; a non-empty one counts as in flight and must be
// passed to enqueue after the lock is released.
func (r *Repo) detach(k pack.Kind) *packWriter {
	pw := r.writers[k]
	r.writers[k] = nil
	if pw == nil {
		return nil
	}
	if pw.w.Len() == 0 {
		_, _ = pw.af.finish()
		_ = pw.f.Close()
		_ = os.Remove(pw.path)
		return nil
	}
	r.inflight++
	return pw
}

// enqueue hands detached packs to the sealer (caller must not hold mu).
func (r *Repo) enqueue(pws []*packWriter) {
	for _, pw := range pws {
		r.sealQ <- pw
	}
}

// sealer seals packs in order, off the Put path (M2e: sealing under the
// lock stalled every worker).
func (r *Repo) sealer() {
	defer close(r.sealerDone)
	for pw := range r.sealQ {
		info, err := r.sealPack(pw)
		r.mu.Lock()
		if err != nil {
			if r.sealErr == nil {
				r.sealErr = err
			}
		} else {
			r.packs[info.Num] = info
			for _, e := range pw.w.Entries() {
				delete(r.pending, e.ID)
			}
			r.commitGen.Add(1)
		}
		r.inflight--
		r.sealed.Broadcast()
		r.mu.Unlock()
	}
}

// sealPack finishes a pack: trailer, fsync, rename to its content name,
// fsync dir, then commit to the index (ADR-0006 P-5). Runs without mu.
func (r *Repo) sealPack(pw *packWriter) (index.PackInfo, error) {
	_, err := pw.w.Close() // trailer + flush into the async writer
	name, ferr := pw.af.finish()
	if err == nil {
		err = ferr
	}
	if err == nil {
		err = pw.f.Sync()
	}
	if cerr := pw.f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(pw.path)
		return index.PackInfo{}, fmt.Errorf("repo: seal pack: %w", err)
	}
	dst := r.packPath(name)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return index.PackInfo{}, fmt.Errorf("repo: %w", err)
	}
	if err := syncDir(filepath.Join(r.dir, packsDir)); err != nil {
		return index.PackInfo{}, err
	}
	if err := os.Rename(pw.path, dst); err != nil {
		return index.PackInfo{}, fmt.Errorf("repo: %w", err)
	}
	if err := syncDir(filepath.Dir(dst)); err != nil {
		return index.PackInfo{}, err
	}
	if r.afterRename != nil {
		if err := r.afterRename(); err != nil {
			return index.PackInfo{}, err
		}
	}
	info := index.PackInfo{
		Num: r.idx.NextPackNum(), Name: name, Size: uint64(pw.w.Size()), Kind: pw.w.Kind(), //nolint:gosec // size ≤ pack.MaxSize
		Count: uint32(pw.w.Len()), CreatedNs: time.Now().UnixNano(), //nolint:gosec // count bounded by pack size
	}
	if err := r.idx.Commit(info, pw.w.Entries()); err != nil {
		return index.PackInfo{}, err
	}
	return info, nil
}

// Flush seals and commits all open packs and waits for the sealer. After
// Flush every blob put so far is durable and readable.
func (r *Repo) Flush() error {
	r.mu.Lock()
	if err := r.writable(); err != nil {
		r.mu.Unlock()
		return err
	}
	var full []*packWriter
	for _, k := range []pack.Kind{pack.KindData, pack.KindMeta} {
		full = appendNonNil(full, r.detach(k))
	}
	r.mu.Unlock()
	r.enqueue(full)
	r.mu.Lock()
	defer r.mu.Unlock()
	for r.inflight > 0 {
		r.sealed.Wait()
	}
	if r.sealErr != nil {
		return fmt.Errorf("repo: pack write failed: %w", r.sealErr)
	}
	return nil
}

// Missing returns the IDs not stored (neither committed nor pending), in
// input order (S-5.3).
func (r *Repo) Missing(ids []pack.ID) ([]pack.ID, error) {
	// Index first, then pending: a block moves from pending to the index
	// only after its commit, so it is seen in at least one of the two.
	if r.shut.Load() {
		return nil, errors.New("repo: closed")
	}
	miss, err := r.idx.Missing(ids)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := miss[:0]
	for _, id := range miss {
		if _, ok := r.pending[id]; !ok {
			out = append(out, id)
		}
	}
	return out, nil
}

// Get reads and verifies a committed blob. Blobs still pending (not yet
// flushed) return ErrNotFound.
func (r *Repo) Get(id pack.ID) ([]byte, pack.Type, error) {
	if r.shut.Load() {
		return nil, 0, errors.New("repo: closed")
	}
	loc, ok, err := r.idx.Get(id)
	if err != nil {
		return nil, 0, err
	}
	if !ok {
		return nil, 0, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	r.mu.Lock()
	p, ok := r.packs[loc.Pack]
	r.mu.Unlock()
	if !ok {
		return nil, 0, fmt.Errorf("repo: block %s: unknown pack %d", id, loc.Pack)
	}
	f, release, err := r.files.open(loc.Pack, r.packPath(p.Name))
	if err != nil {
		return nil, 0, fmt.Errorf("repo: %w", err)
	}
	defer release()
	blob, err := pack.ReadRecord(f, loc.Entry(id))
	if err != nil {
		return nil, 0, fmt.Errorf("repo: block %s: %w", id, err)
	}
	return blob, loc.Type, nil
}

// GetBatch reads the committed blobs ids in storage order (pack, then
// offset), opening each pack once, and calls fn for each; ids not stored
// get ErrNotFound. Each blob is a new slice the caller may keep. An error
// from fn stops the batch and is returned (ADR-0007 R-4).
func (r *Repo) GetBatch(ids []pack.ID, fn func(id pack.ID, blob []byte, t pack.Type, err error) error) error {
	if r.shut.Load() {
		return errors.New("repo: closed")
	}
	items := make([]batchItem, 0, len(ids))
	for _, id := range ids {
		loc, ok, err := r.idx.Get(id)
		if err == nil && !ok {
			err = fmt.Errorf("%w: %s", ErrNotFound, id)
		}
		if err != nil {
			if ferr := fn(id, nil, 0, err); ferr != nil {
				return ferr
			}
			continue
		}
		items = append(items, batchItem{id, loc})
	}
	slices.SortFunc(items, func(a, b batchItem) int {
		return cmp.Or(cmp.Compare(a.loc.Pack, b.loc.Pack), cmp.Compare(a.loc.Offset, b.loc.Offset))
	})
	for i := 0; i < len(items); {
		num := items[i].loc.Pack
		j := i
		for j < len(items) && items[j].loc.Pack == num {
			j++
		}
		if err := r.readPackItems(num, items[i:j], fn); err != nil {
			return err
		}
		i = j
	}
	return nil
}

type batchItem struct {
	id  pack.ID
	loc index.Loc
}

// readPackItems reads items, all in pack num, through one open file.
func (r *Repo) readPackItems(num uint32, items []batchItem, fn func(id pack.ID, blob []byte, t pack.Type, err error) error) error {
	r.mu.Lock()
	p, ok := r.packs[num]
	r.mu.Unlock()
	var f *os.File
	var release func()
	var err error
	if !ok {
		err = fmt.Errorf("repo: unknown pack %d", num)
	} else if f, release, err = r.files.open(num, r.packPath(p.Name)); err != nil {
		err = fmt.Errorf("repo: %w", err)
	} else {
		defer release()
	}
	for _, it := range items {
		id, loc := it.id, it.loc
		var blob []byte
		rerr := err
		if rerr == nil {
			if blob, rerr = pack.ReadRecord(f, loc.Entry(id)); rerr != nil {
				rerr = fmt.Errorf("repo: block %s: %w", id, rerr)
			}
		}
		if ferr := fn(id, blob, loc.Type, rerr); ferr != nil {
			return ferr
		}
	}
	return nil
}

// AddSnapshot flushes all packs, then records the snapshot ref, so a ref never
// points at uncommitted blocks (ADR-0006 P-5). Both the snapshot object and
// its RefList must be stored.
func (r *Repo) AddSnapshot(client ClientID, t time.Time, id, refList pack.ID) error {
	if err := r.Flush(); err != nil {
		return err
	}
	for _, x := range []pack.ID{id, refList} {
		if _, ok, err := r.idx.Get(x); err != nil || !ok {
			return fmt.Errorf("repo: object %s not stored: %w", x, errors.Join(err, ErrNotFound))
		}
	}
	return r.idx.AddSnapshot(index.SnapshotRef{Client: client, TimeNs: t.UnixNano(), ID: id, RefList: refList})
}

// Snapshots lists snapshot refs of client (all if nil), oldest first.
func (r *Repo) Snapshots(client *ClientID) ([]index.SnapshotRef, error) {
	return r.idx.Snapshots(client)
}
