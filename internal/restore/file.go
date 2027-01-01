// SPDX-License-Identifier: MIT

package restore

import (
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/maarten-boot/amrta/internal/compress"
	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/format"
	"github.com/maarten-boot/amrta/internal/hash"
	"github.com/maarten-boot/amrta/internal/pack"
)

// file restores (or verifies) the content of e into p, which does not
// exist: data regions in chunk order, holes skipped, every chunk and the
// whole file checked (S-4.7).
func (r *runner) file(e *format.Entry, p string) error {
	if !r.fetch {
		return nil // dry run
	}
	var w io.WriteSeeker = discard{}
	var f *os.File
	if r.write {
		var err error
		f, err = os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // path built from validated names under target
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		w = f
	}
	fh := hash.New()
	var off uint64
	holes := e.Holes
	whole := true
	for _, c := range e.Chunks {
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
	if whole && fh.Key() != e.FileKey && (len(e.Chunks) != 0 || !e.FileKey.IsZero()) {
		return fmt.Errorf("%w: file key mismatch", ErrIntegrity)
	}
	if f != nil {
		if err := f.Truncate(int64(e.Size)); err != nil { //nolint:gosec // size from a validated entry
			return err
		}
		return f.Close()
	}
	return nil
}

type discard struct{}

func (discard) Write(p []byte) (int, error)    { return len(p), nil }
func (discard) Seek(int64, int) (int64, error) { return 0, nil }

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
