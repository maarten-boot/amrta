// SPDX-License-Identifier: MIT

package restore

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/maarten-boot/amrta/internal/classify"
	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/format"
	"github.com/maarten-boot/amrta/internal/hash"
	"github.com/maarten-boot/amrta/internal/pack"
)

// reversed is a BatchSource that delivers blocks in reverse request order,
// so every multi-chunk file arrives out of order.
type reversed struct {
	mem
	batches int
	onBatch func()
}

func (r *reversed) GetBatch(ids []crypt.BlockID, fn func(crypt.BlockID, []byte, pack.Type, error) error) error {
	r.batches++
	if r.onBatch != nil {
		r.onBatch()
	}
	for _, id := range slices.Backward(ids) {
		b, t, err := r.Get(id)
		if ferr := fn(id, b, t, err); ferr != nil {
			return ferr
		}
	}
	return nil
}

// bigFile builds a file entry of n distinct chunks plus one repeated chunk.
func (m mem) bigFile(name string, n int) (format.Entry, []byte) {
	var all []byte
	var refs []format.ChunkRef
	rep := []byte("repeated chunk")
	for i := range n {
		d := bytes.Repeat([]byte{byte(i), byte(i >> 8)}, 100+i)
		if i%3 == 0 {
			d = rep
		}
		refs = append(refs, m.chunk(d))
		all = append(all, d...)
	}
	return format.Entry{
		Name: []byte(name), Type: format.TypeFile, Mode: 0o644, Class: classify.Default,
		Size: uint64(len(all)), FileKey: hash.Sum(all), Chunks: refs,
	}, all
}

func smallBatches(t *testing.T, bytesLimit uint64, files int) {
	t.Helper()
	ob, of := batchBytes, batchFiles
	batchBytes, batchFiles = bytesLimit, files
	t.Cleanup(func() { batchBytes, batchFiles = ob, of })
}

// T-174 → S-9.1, S-4.7 (ADR-0007 R-4): chunks arriving out of order, split
// over many batches, shared between files and within a file, are written
// and checked correctly by parallel workers.
func TestPipelineOutOfOrder(t *testing.T) {
	smallBatches(t, 1000, 2)
	src := &reversed{mem: mem{}}
	a, da := src.bigFile("a", 40)
	b, db := src.bigFile("b", 25)
	snap := src.snapshot(t, []format.Entry{a, b})
	dst := t.TempDir()
	res, err := Restore(context.Background(), src, snap, dst, Options{Keys: keys, Workers: 4})
	if err != nil || len(res.Errors) != 0 {
		t.Fatalf("%v %v", err, res.Errors)
	}
	for name, want := range map[string][]byte{"a": da, "b": db} {
		got, _ := os.ReadFile(filepath.Join(dst, name))
		if !bytes.Equal(got, want) {
			t.Errorf("%s: content differs", name)
		}
	}
	if src.batches < 5 {
		t.Errorf("only %d batches", src.batches)
	}
	if res.Bytes != uint64(len(da)+len(db)) {
		t.Errorf("bytes %d", res.Bytes)
	}
	// Verify through the same path; a wrong file key is still caught.
	bad := a
	bad.Name, bad.FileKey = []byte("bad"), hash.Sum([]byte("other"))
	bad.FileKey.Len = a.FileKey.Len
	snap2 := src.snapshot(t, []format.Entry{a, bad})
	res, err = Verify(context.Background(), src, snap2, Options{Keys: keys, Workers: 3})
	if err != nil || len(res.Errors) != 1 || !errors.Is(res.Errors[0].Err, ErrIntegrity) {
		t.Fatalf("verify: %v %v", err, res.Errors)
	}
}

// T-174: cancelling during the fetch stops the restore and closes files.
func TestPipelineCancel(t *testing.T) {
	smallBatches(t, 500, 1)
	ctx, cancel := context.WithCancel(context.Background())
	src := &reversed{mem: mem{}}
	src.onBatch = func() {
		if src.batches == 2 {
			cancel()
		}
	}
	var ents []format.Entry
	for _, n := range []string{"a", "b", "c", "d"} {
		e, _ := src.bigFile(n, 10)
		ents = append(ents, e)
	}
	snap := src.snapshot(t, ents)
	_, err := Restore(ctx, src, snap, t.TempDir(), Options{Keys: keys})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

// A source that drops blocks from a batch: the uses fail, nothing hangs.
type dropping struct{ mem }

func (d dropping) GetBatch(ids []crypt.BlockID, fn func(crypt.BlockID, []byte, pack.Type, error) error) error {
	for _, id := range ids[1:] {
		b, t, err := d.Get(id)
		if ferr := fn(id, b, t, err); ferr != nil {
			return ferr
		}
	}
	return nil
}

func TestPipelineDroppedBlock(t *testing.T) {
	src := dropping{mem{}}
	a, _ := src.bigFile("a", 5)
	snap := src.snapshot(t, []format.Entry{a})
	res, err := Verify(context.Background(), src, snap, Options{Keys: keys})
	if err != nil || len(res.Errors) != 1 {
		t.Fatalf("%v %v", err, res.Errors)
	}
}
