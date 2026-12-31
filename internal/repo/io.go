// SPDX-License-Identifier: MIT

package repo

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.writable(); err != nil {
		return false, err
	}
	if _, ok := r.pending[id]; ok {
		return false, nil
	}
	if _, ok, err := r.idx.Get(id); err != nil || ok {
		return false, err
	}
	k := t.Kind()
	for attempt := 0; ; attempt++ {
		pw, err := r.writer(k)
		if err != nil {
			return false, err
		}
		_, err = pw.w.Add(id, t, blob)
		if errors.Is(err, pack.ErrFull) && attempt == 0 && pw.w.Len() > 0 {
			if err := r.seal(k); err != nil {
				return false, err
			}
			continue
		}
		if err != nil {
			return false, err
		}
		break
	}
	r.pending[id] = struct{}{}
	if r.writers[k].w.Size() >= r.target {
		if err := r.seal(k); err != nil {
			return false, err
		}
	}
	return true, nil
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
	w, err := pack.NewWriter(f, k)
	if err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return nil, err
	}
	pw := &packWriter{f: f, w: w, path: f.Name()}
	r.writers[k] = pw
	return pw, nil
}

// seal finishes the open pack of kind k: trailer, fsync, rename to its
// content name, fsync dir, then commit to the index (ADR-0006 P-5).
func (r *Repo) seal(k pack.Kind) error {
	pw := r.writers[k]
	if pw == nil {
		return nil
	}
	r.writers[k] = nil
	if pw.w.Len() == 0 {
		_ = pw.f.Close()
		return os.Remove(pw.path)
	}
	name, err := pw.w.Close()
	if err == nil {
		err = pw.f.Sync()
	}
	if cerr := pw.f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(pw.path)
		return fmt.Errorf("repo: seal pack: %w", err)
	}
	dst := r.packPath(name)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return fmt.Errorf("repo: %w", err)
	}
	if err := syncDir(filepath.Join(r.dir, packsDir)); err != nil {
		return err
	}
	if err := os.Rename(pw.path, dst); err != nil {
		return fmt.Errorf("repo: %w", err)
	}
	if err := syncDir(filepath.Dir(dst)); err != nil {
		return err
	}
	if r.afterRename != nil {
		if err := r.afterRename(); err != nil {
			return err
		}
	}
	info := index.PackInfo{
		Num: r.idx.NextPackNum(), Name: name, Size: uint64(pw.w.Size()), Kind: k, //nolint:gosec // size ≤ pack.MaxSize
		Count: uint32(pw.w.Len()), CreatedNs: time.Now().UnixNano(), //nolint:gosec // count bounded by pack size
	}
	if err := r.idx.Commit(info, pw.w.Entries()); err != nil {
		return err
	}
	r.packs[info.Num] = info
	for _, e := range pw.w.Entries() {
		delete(r.pending, e.ID)
	}
	return nil
}

// Flush seals and commits all open packs. After Flush every blob put so far
// is durable and readable.
func (r *Repo) Flush() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.writable(); err != nil {
		return err
	}
	return r.flushLocked()
}

func (r *Repo) flushLocked() error {
	if r.ro {
		return nil
	}
	var first error
	for _, k := range []pack.Kind{pack.KindData, pack.KindMeta} {
		if err := r.seal(k); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Missing returns the IDs not stored (neither committed nor pending), in
// input order (S-5.3).
func (r *Repo) Missing(ids []pack.ID) ([]pack.ID, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	miss, err := r.idx.Missing(ids)
	if err != nil {
		return nil, err
	}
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

// AddSnapshot flushes all packs, then records the snapshot ref, so a ref never
// points at uncommitted blocks (ADR-0006 P-5). Both the snapshot object and
// its RefList must be stored.
func (r *Repo) AddSnapshot(client ClientID, t time.Time, id, refList pack.ID) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.writable(); err != nil {
		return err
	}
	if err := r.flushLocked(); err != nil {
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
