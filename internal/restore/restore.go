// SPDX-License-Identifier: MIT

// Package restore reads snapshots back: full restore to a directory and
// verification without writing (S-9.1, S-4.7, S-10.2). Every chunk and every
// file is checked against its content key. M2 scope: files, dirs, symlinks,
// FIFOs, mode and times; ownership, xattrs, devices, partial restore in M3.
package restore

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/maarten-boot/amrta/internal/compress"
	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/format"
	"github.com/maarten-boot/amrta/internal/hash"
	"github.com/maarten-boot/amrta/internal/object"
	"github.com/maarten-boot/amrta/internal/pack"
)

// ErrIntegrity marks data that does not match its content key (S-4.7).
var ErrIntegrity = errors.New("restore: integrity check failed")

// Source reads stored blocks: the local repository now, the server in M4.
type Source interface {
	Get(id crypt.BlockID) ([]byte, pack.Type, error)
}

// Options configure Restore and Verify.
type Options struct {
	Keys        *crypt.Keys
	GroupSecret []byte // for shared chunks with group 0 (ADR-0004 A-3)
	Overwrite   bool   // replace existing files (default: refuse)
	// Subset is for Verify: check only chunks whose ID falls in this
	// percentage (1..99; 0 or ≥ 100 = all). Selection is by block ID, so
	// repeated runs check the same chunks and shared chunks are picked
	// once. Trees and metadata are always checked; the file key only for
	// files whose chunks were all selected (S-10.2).
	Subset int
}

// selected reports whether chunk id is in the verify subset.
func (o *Options) selected(id crypt.BlockID) bool {
	if o.Subset <= 0 || o.Subset >= 100 {
		return true
	}
	return binary.BigEndian.Uint64(id[:8])%100 < uint64(o.Subset)
}

// EntryError is one entry that failed.
type EntryError struct {
	Path string
	Err  error
}

func (e EntryError) Error() string { return e.Path + ": " + e.Err.Error() }

// Result of Restore or Verify.
type Result struct {
	Files, Dirs, Other, Skipped uint64
	Bytes                       uint64
	Errors                      []EntryError
}

// LoadSnapshot reads and decodes a snapshot object.
func LoadSnapshot(src Source, k *crypt.Keys, id crypt.BlockID) (*format.Snapshot, error) {
	b, err := loadMeta(src, k, id)
	if err != nil {
		return nil, err
	}
	return format.UnmarshalSnapshot(b)
}

// LoadTree reads and decodes a tree object.
func LoadTree(src Source, k *crypt.Keys, id crypt.BlockID) (*format.Tree, error) {
	b, err := loadMeta(src, k, id)
	if err != nil {
		return nil, err
	}
	return format.UnmarshalTree(b)
}

func loadMeta(src Source, k *crypt.Keys, id crypt.BlockID) ([]byte, error) {
	blob, t, err := src.Get(id)
	if err != nil {
		return nil, err
	}
	if t != pack.TypeMeta {
		return nil, fmt.Errorf("%w: block %s is type %d, want meta", ErrIntegrity, id, t)
	}
	return object.OpenMeta(k, id, blob)
}

type runner struct {
	ctx    context.Context
	src    Source
	o      Options
	write  bool
	res    Result
	buf    []byte // decrypted payload
	plain  []byte // decompressed chunk
	target string
}

// Restore writes snapshot snap below target (created if missing). Entries
// that fail are listed in Result.Errors; the error return is for failures
// that stop the whole restore (snapshot or root unreadable, cancellation).
func Restore(ctx context.Context, src Source, snap crypt.BlockID, target string, o Options) (*Result, error) {
	if err := os.MkdirAll(target, 0o700); err != nil {
		return nil, fmt.Errorf("restore: %w", err)
	}
	r := &runner{ctx: ctx, src: src, o: o, write: true, target: target}
	return r.run(snap)
}

// Verify reads and checks every block of snapshot snap without writing
// (check --read-data, S-10.2).
func Verify(ctx context.Context, src Source, snap crypt.BlockID, o Options) (*Result, error) {
	r := &runner{ctx: ctx, src: src, o: o}
	return r.run(snap)
}

func (r *runner) run(snap crypt.BlockID) (*Result, error) {
	if r.o.Keys == nil {
		return nil, errors.New("restore: keys required")
	}
	s, err := LoadSnapshot(r.src, r.o.Keys, snap)
	if err != nil {
		return nil, fmt.Errorf("restore: snapshot %s: %w", snap, err)
	}
	if err := r.dir(s.Root, r.target); err != nil {
		return nil, err
	}
	return &r.res, nil
}

func (r *runner) fail(path string, err error) {
	r.res.Errors = append(r.res.Errors, EntryError{Path: path, Err: err})
}

// dir restores the tree id into directory path (already created).
func (r *runner) dir(id crypt.BlockID, path string) error {
	if err := r.ctx.Err(); err != nil {
		return err
	}
	t, err := LoadTree(r.src, r.o.Keys, id)
	if err != nil {
		if path == r.target {
			return fmt.Errorf("restore: root tree: %w", err)
		}
		r.fail(path, err)
		return nil
	}
	for i := range t.Entries {
		ent := &t.Entries[i]
		p := filepath.Join(path, string(ent.Name)) // names are validated: no '/', '.', '..'
		if err := r.entry(ent, p); err != nil {
			if r.ctx.Err() != nil {
				return r.ctx.Err()
			}
			r.fail(p, err)
		}
	}
	return nil
}

func (r *runner) entry(ent *format.Entry, p string) error {
	switch ent.Type {
	case format.TypeDir:
		r.res.Dirs++
		if r.write {
			if err := mkdirSafe(p, r.o.Overwrite); err != nil {
				return err
			}
		}
		if err := r.dir(ent.Subtree, p); err != nil {
			return err
		}
		return r.meta(ent, p) // after children: their creation changed mtime
	case format.TypeFile:
		r.res.Files++
		if err := r.file(ent, p); err != nil {
			return err
		}
		return r.meta(ent, p)
	case format.TypeSymlink:
		r.res.Other++
		if !r.write {
			return nil
		}
		if r.o.Overwrite {
			_ = removeNonDir(p)
		}
		return os.Symlink(string(ent.Target), p)
	case format.TypeFIFO:
		r.res.Other++
		if !r.write {
			return nil
		}
		if r.o.Overwrite {
			_ = removeNonDir(p)
		}
		if err := syscall.Mkfifo(p, ent.Mode&0o777); err != nil {
			return &os.PathError{Op: "mkfifo", Path: p, Err: err}
		}
		return r.meta(ent, p)
	default: // devices (need root, M3) and sockets (never restored, S-1.9)
		r.res.Skipped++
		return nil
	}
}

func (r *runner) meta(ent *format.Entry, p string) error {
	if !r.write {
		return nil
	}
	if err := os.Chmod(p, os.FileMode(ent.Mode&0o777)|modeBits(ent.Mode)); err != nil {
		return err
	}
	atime := time.Unix(0, ent.AtimeNs)
	if ent.AtimeNs == 0 {
		atime = time.Unix(0, ent.MtimeNs) // not recorded: use mtime
	}
	return os.Chtimes(p, atime, time.Unix(0, ent.MtimeNs))
}

func modeBits(m uint32) os.FileMode {
	var fm os.FileMode
	if m&syscall.S_ISUID != 0 {
		fm |= os.ModeSetuid
	}
	if m&syscall.S_ISGID != 0 {
		fm |= os.ModeSetgid
	}
	if m&syscall.S_ISVTX != 0 {
		fm |= os.ModeSticky
	}
	return fm
}

func mkdirSafe(p string, overwrite bool) error {
	err := os.Mkdir(p, 0o700)
	if err == nil || !errors.Is(err, os.ErrExist) || !overwrite {
		return err
	}
	fi, lerr := os.Lstat(p)
	if lerr != nil {
		return lerr
	}
	if !fi.IsDir() { // never follow a symlink or replace a file silently
		return fmt.Errorf("restore: %s exists and is not a directory", p)
	}
	return nil
}

func removeNonDir(p string) error {
	fi, err := os.Lstat(p)
	if err != nil || fi.IsDir() {
		return err
	}
	return os.Remove(p)
}

// file restores (or verifies) one regular file: data regions in chunk
// order, holes skipped, every chunk and the whole file checked (S-4.7).
func (r *runner) file(ent *format.Entry, p string) error {
	var w io.WriteSeeker
	var f *os.File
	if r.write {
		flags := os.O_WRONLY | os.O_CREATE | syscall.O_NOFOLLOW
		if r.o.Overwrite {
			flags |= os.O_TRUNC
		} else {
			flags |= os.O_EXCL
		}
		var err error
		f, err = os.OpenFile(p, flags, 0o600) //nolint:gosec // path built from validated names under target
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		w = f
	} else {
		w = discard{}
	}
	if ent.LinkID != 0 && !ent.LinkHead {
		return nil // hardlink members: M3
	}
	fh := hash.New()
	var off uint64
	holes := ent.Holes
	whole := true
	for _, c := range ent.Chunks {
		for len(holes) > 0 && holes[0].Off == off {
			off += holes[0].Len
			holes = holes[1:]
		}
		if !r.write && !r.o.selected(c.ID) {
			whole = false
			off += c.Key.Len
			continue
		}
		data, err := r.chunk(c)
		if err != nil {
			return err
		}
		if _, err := w.Seek(int64(off), io.SeekStart); err != nil { //nolint:gosec // off ≤ entry size
			return err
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
		_, _ = fh.Write(data)
		off += uint64(len(data))
		r.res.Bytes += uint64(len(data))
	}
	if whole && fh.Key() != ent.FileKey && (len(ent.Chunks) != 0 || !ent.FileKey.IsZero()) {
		return fmt.Errorf("%w: file key mismatch", ErrIntegrity)
	}
	if f != nil {
		if err := f.Truncate(int64(ent.Size)); err != nil { //nolint:gosec // size from a validated entry
			return err
		}
		return f.Close()
	}
	return nil
}

func (r *runner) chunk(c format.ChunkRef) ([]byte, error) {
	blob, t, err := r.src.Get(c.ID)
	if err != nil {
		return nil, err
	}
	if t != pack.TypeChunk {
		return nil, fmt.Errorf("%w: block %s is type %d", ErrIntegrity, c.ID, t)
	}
	var alg compress.Algorithm
	switch c.Mode {
	case crypt.Full:
		r.buf, alg, err = r.o.Keys.OpenTo(r.buf[:0], c.ID, blob)
	case crypt.Shared:
		r.buf, alg, err = crypt.OpenSharedTo(r.buf[:0], c.Key, r.o.GroupSecret, c.ID, blob)
	default:
		err = fmt.Errorf("%w: chunk mode %v", ErrIntegrity, c.Mode)
	}
	if err != nil {
		return nil, fmt.Errorf("chunk %s: %w", c.ID, err)
	}
	if c.Key.Len > compress.MaxSize {
		return nil, fmt.Errorf("%w: chunk length %d", ErrIntegrity, c.Key.Len)
	}
	r.plain, err = compress.Decompress(r.plain[:0], r.buf, alg, int(c.Key.Len))
	if err != nil {
		return nil, fmt.Errorf("chunk %s: %w", c.ID, err)
	}
	if hash.Sum(r.plain) != c.Key {
		return nil, fmt.Errorf("%w: chunk %s content key mismatch", ErrIntegrity, c.ID)
	}
	return r.plain, nil
}

type discard struct{}

func (discard) Write(p []byte) (int, error)    { return len(p), nil }
func (discard) Seek(int64, int) (int64, error) { return 0, nil }
