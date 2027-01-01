// SPDX-License-Identifier: MIT

package restore

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maarten-boot/amrta/internal/classify"
	"github.com/maarten-boot/amrta/internal/compress"
	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/format"
	"github.com/maarten-boot/amrta/internal/hash"
	"github.com/maarten-boot/amrta/internal/object"
	"github.com/maarten-boot/amrta/internal/pack"
)

var keys = crypt.Derive(crypt.MasterKey{9})

type blob struct {
	b []byte
	t pack.Type
}

// mem is an in-memory Source.
type mem map[crypt.BlockID]blob

func (m mem) Get(id crypt.BlockID) ([]byte, pack.Type, error) {
	b, ok := m[id]
	if !ok {
		return nil, 0, errors.New("not found")
	}
	return b.b, b.t, nil
}

// enc unwraps format.Marshal results in test setup.
func enc(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

func (m mem) meta(b []byte) crypt.BlockID {
	id, env := object.SealMeta(keys, nil, b, nil)
	m[id] = blob{env, pack.TypeMeta}
	return id
}

func (m mem) chunk(data []byte) format.ChunkRef {
	ck := hash.Sum(data)
	id, env := keys.SealFull(ck, data, compress.None)
	m[id] = blob{env, pack.TypeChunk}
	return format.ChunkRef{Key: ck, ID: id, Mode: crypt.Full}
}

func (m mem) snapshot(t *testing.T, entries []format.Entry) crypt.BlockID {
	t.Helper()
	tr := format.NewTree()
	tr.Entries = entries
	format.SortEntries(tr.Entries)
	root := m.meta(enc(format.Marshal(tr)))
	s := format.NewSnapshot()
	s.Root, s.Paths, s.Hostname = root, [][]byte{[]byte("/")}, "h"
	return m.meta(enc(format.Marshal(s)))
}

// T-138 (S-1.8 restore side): sparse file, devices and sockets skipped.
func TestSparseAndSpecials(t *testing.T) {
	m := mem{}
	a, b := []byte("head"), []byte("tail")
	key := hash.Sum(append(bytes.Clone(a), b...))
	sparse := format.Entry{
		Name: []byte("sparse"), Type: format.TypeFile, Mode: 0o640, MtimeNs: 1e9, Class: classify.Default,
		Size: 4 + 100 + 4 + 50, FileKey: key,
		Chunks: []format.ChunkRef{m.chunk(a), m.chunk(b)},
		Holes:  []format.Extent{{Off: 4, Len: 100}, {Off: 108, Len: 50}},
	}
	snap := m.snapshot(t, []format.Entry{
		sparse,
		{Name: []byte("dev"), Type: format.TypeChar, Mode: 0o600, Rdev: 0x0103},
		{Name: []byte("sock"), Type: format.TypeSocket, Mode: 0o600},
	})
	dst := t.TempDir()
	res, err := Restore(context.Background(), m, snap, dst, Options{Keys: keys})
	if err != nil || len(res.Errors) != 0 {
		t.Fatalf("%v %v", err, res.Errors)
	}
	got, _ := os.ReadFile(filepath.Join(dst, "sparse"))
	want := append(append(append(bytes.Clone(a), make([]byte, 100)...), b...), make([]byte, 50)...)
	if !bytes.Equal(got, want) {
		t.Fatalf("sparse content %q", got)
	}
	if res.Skipped != 2 || res.Files != 1 {
		t.Fatalf("result %+v", res)
	}
	if os.Geteuid() != 0 && (len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0].Error(), "needs root")) {
		t.Fatalf("warnings %v", res.Warnings)
	}
}

func TestIntegrityErrors(t *testing.T) {
	m := mem{}
	good := m.chunk([]byte("good"))
	wrongKey := good
	wrongKey.Key = hash.Sum([]byte("evil"))
	wrongKey.Key.Len = 4
	treeID := m.meta(enc(format.Marshal(format.NewTree())))
	asChunk := good
	asChunk.ID = treeID
	file := func(name string, c format.ChunkRef, fk hash.Key) format.Entry {
		return format.Entry{Name: []byte(name), Type: format.TypeFile, Mode: 0o600, Class: classify.Default, Size: 4, FileKey: fk, Chunks: []format.ChunkRef{c}}
	}
	missing := good
	missing.ID = crypt.BlockID{7}
	snap := m.snapshot(t, []format.Entry{
		file("ok", good, good.Key),
		file("wrongkey", wrongKey, wrongKey.Key),
		file("filekey", good, hash.Sum([]byte("othr"))),
		file("missing", missing, good.Key),
		file("meta-as-chunk", asChunk, good.Key),
		{Name: []byte("baddir"), Type: format.TypeDir, Mode: 0o700, Subtree: crypt.BlockID{8}},
	})
	res, err := Verify(context.Background(), m, snap, Options{Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Errors) != 5 {
		t.Fatalf("errors %v", res.Errors)
	}
	integrity := 0
	for _, e := range res.Errors {
		if errors.Is(e.Err, ErrIntegrity) {
			integrity++
		}
	}
	if integrity != 3 { // wrong chunk key, wrong file key, meta block as chunk
		t.Fatalf("%d integrity errors in %v", integrity, res.Errors)
	}
	// Snapshot/root failures stop the run.
	if _, err := Verify(context.Background(), m, crypt.BlockID{1}, Options{Keys: keys}); err == nil {
		t.Fatal("missing snapshot accepted")
	}
	if _, err := Verify(context.Background(), m, good.ID, Options{Keys: keys}); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("chunk as snapshot err = %v", err)
	}
	if _, err := Verify(context.Background(), m, snap, Options{}); err == nil {
		t.Fatal("no keys accepted")
	}
	s := format.NewSnapshot()
	s.Root, s.Paths, s.Hostname = crypt.BlockID{5}, [][]byte{[]byte("/")}, "h"
	if _, err := Verify(context.Background(), m, m.meta(enc(format.Marshal(s))), Options{Keys: keys}); err == nil {
		t.Fatal("missing root accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Verify(ctx, m, snap, Options{Keys: keys}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel err = %v", err)
	}
}

func TestHelpers(t *testing.T) {
	if modeBits(0o7000) != os.ModeSetuid|os.ModeSetgid|os.ModeSticky || modeBits(0o755) != 0 {
		t.Fatal("modeBits")
	}
	dir := t.TempDir()
	f := filepath.Join(dir, "f")
	_ = os.WriteFile(f, nil, 0o600)
	for s, want := range map[string]Existing{"": Refuse, "refuse": Refuse, "overwrite": Overwrite, "skip": Skip, "changed": Changed} {
		if got, err := ParseExisting(s); err != nil || got != want {
			t.Errorf("ParseExisting(%q) = %v, %v", s, got, err)
		}
	}
	if _, err := ParseExisting("nope"); err == nil {
		t.Error("bad policy accepted")
	}
	if _, err := Restore(context.Background(), mem{}, crypt.BlockID{}, f+"/x", Options{Keys: keys}); err == nil {
		t.Fatal("target below a file accepted")
	}
}

// T-148 → S-10.2: verify subset checks only selected chunks, the same ones
// each run, and skips the file key when chunks were left out.
func TestVerifySubset(t *testing.T) {
	m := mem{}
	var chunks []format.ChunkRef
	var all []byte
	for i := range 200 {
		d := []byte{byte(i), byte(i >> 8), 'x', 'y'}
		chunks = append(chunks, m.chunk(d))
		all = append(all, d...)
	}
	// Corrupt the file key: a full verify must fail, a partial one must not.
	bad := hash.Sum(all)
	bad.SHA256[0] ^= 1
	snap := m.snapshot(t, []format.Entry{{
		Name: []byte("f"), Type: format.TypeFile, Mode: 0o600, Class: classify.Default,
		Size: uint64(len(all)), FileKey: bad, Chunks: chunks,
	}})
	full, err := Verify(context.Background(), m, snap, Options{Keys: keys})
	if err != nil || len(full.Errors) != 1 || full.Bytes != uint64(len(all)) {
		t.Fatalf("full verify: %v %+v", err, full)
	}
	var first uint64
	for range 2 {
		res, err := Verify(context.Background(), m, snap, Options{Keys: keys, Subset: 10})
		if err != nil || len(res.Errors) != 0 {
			t.Fatalf("subset verify: %v %v", err, res.Errors)
		}
		if res.Bytes == 0 || res.Bytes >= full.Bytes/4 {
			t.Fatalf("subset verified %d of %d bytes", res.Bytes, full.Bytes)
		}
		if first != 0 && res.Bytes != first {
			t.Fatal("subset differs between runs")
		}
		first = res.Bytes
	}
	for _, s := range []int{0, 100, 150} {
		if res, _ := Verify(context.Background(), m, snap, Options{Keys: keys, Subset: s}); res.Bytes != full.Bytes {
			t.Fatalf("subset %d is not all", s)
		}
	}
}
