// SPDX-License-Identifier: MIT

package repo

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"lukechampine.com/blake3"

	"github.com/maarten-boot/amrta/internal/compress"
	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/format"
	"github.com/maarten-boot/amrta/internal/hash"
	"github.com/maarten-boot/amrta/internal/pack"
)

func newRepo(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "repo")
	if err := Init(dir, format.NewConfig(NewRepoID(), time.Now().UnixNano())); err != nil {
		t.Fatal(err)
	}
	return dir
}

func openRW(t *testing.T, dir string, o Options) *Repo {
	t.Helper()
	r, err := Open(dir, o)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func shared(s string) (pack.ID, []byte) {
	d := []byte(s)
	return crypt.SealShared(hash.Sum(d), nil, d, compress.None)
}

func pid(b byte) pack.ID { return pack.ID{b, 1, 2, 3} }

func plainID(s string) pack.ID { return blake3.Sum256([]byte(s)) }

var testKeys = crypt.Derive(crypt.MasterKey{7})

// meta returns a meta envelope stored under the fixed id pid(b).
func meta(b byte, payload []byte) (pack.ID, []byte) {
	_, env := testKeys.SealMeta(sha256.Sum256(payload), payload, compress.None)
	return pid(b), env
}

func putMetaRaw(r *Repo, b byte) (bool, error) {
	id, env := meta(b, nil)
	return r.Put(id, pack.TypeMeta, env)
}

func putMeta(t *testing.T, r *Repo, b byte, payload []byte) {
	t.Helper()
	id, env := meta(b, payload)
	if _, err := r.Put(id, pack.TypeMeta, env); err != nil {
		t.Fatal(err)
	}
}

// T-133/T-135: put, dedup, flush, get after reopen; data and meta in separate packs.
func TestPutGet(t *testing.T) {
	dir := newRepo(t)
	r := openRW(t, dir, Options{})
	sid, senv := shared("chunk a")
	if added, err := r.Put(sid, pack.TypeChunk, senv); err != nil || !added {
		t.Fatalf("Put = %v %v", added, err)
	}
	if added, _ := r.Put(sid, pack.TypeChunk, senv); added {
		t.Fatal("pending duplicate added again")
	}
	putMeta(t, r, 9, []byte("tree"))
	if _, err := r.Put(plainID("reflist"), pack.TypePlain, []byte("reflist")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Get(sid); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pending Get err = %v", err)
	}
	miss, _ := r.Missing([]pack.ID{sid, pid(7)})
	if len(miss) != 1 || miss[0] != pid(7) {
		t.Fatalf("Missing with pending = %v", miss)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal("second Close:", err)
	}

	r = openRW(t, dir, Options{ReadOnly: true})
	defer func() { _ = r.Close() }()
	blob, typ, err := r.Get(sid)
	if err != nil || typ != pack.TypeChunk || !bytes.Equal(blob, senv) {
		t.Fatalf("Get = %v %v", typ, err)
	}
	if b, _, _ := r.Get(plainID("reflist")); string(b) != "reflist" {
		t.Fatal("plain blob lost")
	}
	if len(r.packs) != 2 {
		t.Fatalf("%d packs, want 2 (data + meta)", len(r.packs))
	}
	kinds := map[pack.Kind]int{}
	for _, p := range r.packs {
		kinds[p.Kind]++
	}
	if kinds[pack.KindData] != 1 || kinds[pack.KindMeta] != 1 {
		t.Fatalf("pack kinds %v", kinds)
	}
	if _, err := putMetaRaw(r, 1); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("read-only Put err = %v", err)
	}
	if err := r.Flush(); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("read-only Flush err = %v", err)
	}
	rep, err := r.Check()
	if err != nil || !rep.OK() || rep.Packs != 2 || rep.Blocks != 3 {
		t.Fatalf("Check = %+v %v", rep, err)
	}
	if r.Config() == nil || r.Dir() != dir {
		t.Fatal("Config/Dir")
	}
}

// T-135: rotation at target size.
func TestRotation(t *testing.T) {
	dir := newRepo(t)
	r := openRW(t, dir, Options{TargetSize: 4096})
	defer func() { _ = r.Close() }()
	for i := range 20 {
		putMeta(t, r, byte(i), bytes.Repeat([]byte{byte(i)}, 1000))
	}
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	if len(r.packs) < 5 {
		t.Fatalf("only %d packs at 4 KiB target", len(r.packs))
	}
	for i := range 20 {
		if b, _, err := r.Get(pid(byte(i))); err != nil || len(b) != 1000+crypt.Overhead {
			t.Fatalf("block %d: %v", i, err)
		}
	}
	if added, _ := putMetaRaw(r, 3); added {
		t.Fatal("committed duplicate added")
	}
}

// T-134: crash between pack rename and index commit; leftovers in tmp/.
func TestCrashRecovery(t *testing.T) {
	dir := newRepo(t)
	r := openRW(t, dir, Options{})
	sid, senv := shared("survives")
	_, _ = r.Put(sid, pack.TypeChunk, senv)
	r.afterRename = func() error { return errors.New("crash") }
	if err := r.Flush(); err == nil {
		t.Fatal("hook did not fire")
	}
	// Simulated kill: drop everything without committing.
	r.closed = true
	r.release()
	_ = os.WriteFile(filepath.Join(dir, tmpDir, "pack-123"), []byte("half"), 0o600)

	r = openRW(t, dir, Options{})
	defer func() { _ = r.Close() }()
	if len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "re-indexed") {
		t.Fatalf("warnings %v", r.Warnings)
	}
	if b, _, err := r.Get(sid); err != nil || !bytes.Equal(b, senv) {
		t.Fatalf("orphan block not recovered: %v", err)
	}
	if ents, _ := os.ReadDir(filepath.Join(dir, tmpDir)); len(ents) != 0 {
		t.Fatalf("tmp not cleaned: %d entries", len(ents))
	}
	if rep, _ := r.Check(); !rep.OK() {
		t.Fatalf("check after recovery: %v", rep.Problems)
	}
}

// T-100 / T-126: corruption found by Check; Get refuses a flipped blob.
func TestCheckDetectsDamage(t *testing.T) {
	dir := newRepo(t)
	r := openRW(t, dir, Options{})
	sid, senv := shared("to be damaged")
	_, _ = r.Put(sid, pack.TypeChunk, senv)
	_, _ = r.Put(plainID("plain reflist object"), pack.TypePlain, []byte("plain reflist object"))
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	var plainPack string
	for _, p := range r.packs {
		if p.Kind == pack.KindMeta {
			plainPack = r.packPath(p.Name)
		}
	}
	b, _ := os.ReadFile(plainPack)
	b[len(b)-TrailerAndLast] ^= 1
	if err := os.WriteFile(plainPack, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Get(plainID("plain reflist object")); !errors.Is(err, pack.ErrChecksum) {
		t.Fatalf("Get of flipped plain object err = %v", err)
	}
	_ = os.WriteFile(filepath.Join(dir, packsDir, "stray.txt"), nil, 0o600)
	rep, err := r.Check()
	if err != nil {
		t.Fatal(err)
	}
	if rep.OK() || !strings.Contains(strings.Join(rep.Problems, "\n"), "does not match pack name") {
		t.Fatalf("damage not reported: %v", rep.Problems)
	}
	_ = r.Close()
	r = openRW(t, dir, Options{})
	defer func() { _ = r.Close() }()
	if len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "foreign file") {
		t.Fatalf("warnings %v", r.Warnings)
	}
}

// TrailerAndLast points into the last blob: trailer + 1 byte back.
const TrailerAndLast = pack.TrailerSize + 1

func TestSnapshots(t *testing.T) {
	dir := newRepo(t)
	r := openRW(t, dir, Options{})
	defer func() { _ = r.Close() }()
	c := ClientIDFromPublicKey([]byte("pubkey"))
	rl := plainID("reflist")
	if err := r.AddSnapshot(c, time.Unix(1, 0), pid(1), rl); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ref to missing object err = %v", err)
	}
	putMeta(t, r, 1, []byte("snapshot"))
	if err := r.AddSnapshot(c, time.Unix(1, 0), pid(1), rl); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ref to missing reflist err = %v", err)
	}
	_, _ = r.Put(rl, pack.TypePlain, []byte("reflist"))
	if err := r.AddSnapshot(c, time.Unix(1, 0), pid(1), rl); err != nil {
		t.Fatal(err)
	}
	refs, err := r.Snapshots(&c)
	if err != nil || len(refs) != 1 || refs[0].ID != pid(1) || refs[0].RefList != rl || refs[0].TimeNs != 1e9 {
		t.Fatalf("Snapshots = %+v %v", refs, err)
	}
}

func TestLockAndErrors(t *testing.T) {
	dir := newRepo(t)
	r := openRW(t, dir, Options{})
	if _, err := Open(dir, Options{}); !errors.Is(err, ErrLocked) {
		t.Fatalf("second writer err = %v", err)
	}
	if _, err := Open(dir, Options{ReadOnly: true}); !errors.Is(err, ErrLocked) {
		t.Fatalf("reader during write err = %v", err)
	}
	if _, err := r.Put(pid(1), 0, nil); err == nil {
		t.Fatal("type 0 accepted")
	}
	_ = r.Close()
	if _, err := putMetaRaw(r, 1); err == nil {
		t.Fatal("Put after Close accepted")
	}
	r1 := openRW(t, dir, Options{ReadOnly: true})
	if _, err := Open(dir, Options{ReadOnly: true}); !errors.Is(err, ErrLocked) {
		t.Fatalf("second reader err = %v", err)
	}
	_ = r1.Close()

	if err := Init(dir, format.NewConfig(NewRepoID(), 1)); !errors.Is(err, ErrExists) {
		t.Fatalf("Init on existing err = %v", err)
	}
	if err := Init(filepath.Join(t.TempDir(), "x"), &format.Config{}); err == nil {
		t.Fatal("invalid config accepted")
	}
	if _, err := Open(filepath.Join(t.TempDir(), "none"), Options{}); err == nil {
		t.Fatal("open of missing repo succeeded")
	}
}

// T-136: config checksum.
func TestConfigChecksum(t *testing.T) {
	dir := newRepo(t)
	p := filepath.Join(dir, configFile)
	b, _ := os.ReadFile(p)
	for _, bad := range [][]byte{b[:10], append(bytes.Clone(b[:len(b)-1]), b[len(b)-1]^1)} {
		_ = os.Remove(p)
		_ = os.WriteFile(p, bad, 0o600)
		if _, err := Open(dir, Options{}); !errors.Is(err, ErrConfig) {
			t.Fatalf("bad config err = %v", err)
		}
	}
}

// S-4.6: envelopes are validated on Put; shared IDs must match.
func TestPutValidation(t *testing.T) {
	r := openRW(t, newRepo(t), Options{})
	defer func() { _ = r.Close() }()
	sid, senv := shared("honest")
	_, menv := meta(1, []byte("m"))
	_, fenv := testKeys.SealFull(hash.Sum([]byte("f")), []byte("f"), compress.None)
	for name, c := range map[string]struct {
		id   pack.ID
		t    pack.Type
		blob []byte
	}{
		"poisoned shared": {pid(1), pack.TypeChunk, senv},
		"meta as chunk":   {pid(2), pack.TypeChunk, menv},
		"chunk as meta":   {sid, pack.TypeMeta, senv},
		"garbage chunk":   {pid(3), pack.TypeChunk, []byte("not an envelope at all, long enough to parse.....")},
		"type 9":          {pid(4), 9, nil},
		"plain wrong ID":  {pid(6), pack.TypePlain, []byte("p")},
	} {
		if _, err := r.Put(c.id, c.t, c.blob); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if added, err := r.Put(pid(5), pack.TypeChunk, fenv); err != nil || !added {
		t.Fatalf("full chunk: %v", err)
	}
}

func TestConcurrentPut(t *testing.T) {
	r := openRW(t, newRepo(t), Options{TargetSize: 64 << 10})
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 200 {
				id, env := shared(fmt.Sprint(i % 300 * (g%2 + 1)))
				if _, err := r.Put(id, pack.TypeChunk, env); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r = openRW(t, r.Dir(), Options{ReadOnly: true})
	defer func() { _ = r.Close() }()
	rep, err := r.Check()
	if err != nil || !rep.OK() {
		t.Fatalf("check: %v %v", rep, err)
	}
	if rep.Blocks != 300 {
		t.Fatalf("%d blocks, want 300 distinct", rep.Blocks)
	}
}

// T-100: Check reports a missing pack file, index/pack mismatch and an
// unreadable damaged orphan.
func TestCheckProblems(t *testing.T) {
	dir := newRepo(t)
	r := openRW(t, dir, Options{})
	sid, senv := shared("x")
	_, _ = r.Put(sid, pack.TypeChunk, senv)
	putMeta(t, r, 1, []byte("y"))
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	var dataNum uint32
	for n, p := range r.packs {
		if p.Kind == pack.KindData {
			dataNum = n
		} else if err := os.Remove(r.packPath(p.Name)); err != nil {
			t.Fatal(err)
		}
	}
	// Index entry pointing at a wrong offset in the data pack.
	l, _, _ := r.idx.Get(sid)
	e := l.Entry(sid)
	e.Offset++
	if err := r.idx.Commit(r.packs[dataNum], []pack.Entry{e}); err != nil {
		t.Fatal(err)
	}
	rep, err := r.Check()
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(rep.Problems, "\n")
	for _, want := range []string{"no such file", "index {"} {
		if !strings.Contains(all, want) {
			t.Errorf("problem %q not reported in:\n%s", want, all)
		}
	}
	// A damaged, unindexed pack file is left in place with a warning.
	_ = r.Close()
	bad := filepath.Join(dir, packsDir, "ab", "ab"+strings.Repeat("0", 62)+packExt)
	_ = os.MkdirAll(filepath.Dir(bad), 0o700)
	_ = os.WriteFile(bad, []byte("junk"), 0o600)
	r = openRW(t, dir, Options{})
	defer func() { _ = r.Close() }()
	if len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "damaged") {
		t.Fatalf("warnings %v", r.Warnings)
	}
	rep, _ = r.Check()
	if !strings.Contains(strings.Join(rep.Problems, "\n"), "unindexed pack file") {
		t.Fatalf("unindexed file not reported: %v", rep.Problems)
	}
}

func TestFileCache(t *testing.T) {
	dir := newRepo(t)
	r := openRW(t, dir, Options{TargetSize: 1})
	defer func() { _ = r.Close() }()
	r.files = newFileCache(2)
	for i := range 5 {
		putMeta(t, r, byte(i), []byte{byte(i)})
	}
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		for i := range 5 {
			if _, _, err := r.Get(pid(byte(i))); err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(r.files.files) != 2 || len(r.files.order) != 2 {
		t.Fatalf("cache holds %d files", len(r.files.files))
	}
	// A handle evicted while in use is closed on release.
	l, _, _ := r.idx.Get(pid(0))
	f, release, err := r.files.open(l.Pack, r.packPath(r.packs[l.Pack].Name))
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i < 5; i++ {
		_, _, _ = r.Get(pid(byte(i)))
	}
	if _, err := f.Stat(); err != nil {
		t.Fatal("in-use handle closed early")
	}
	release()
	if _, err := f.Stat(); err == nil {
		t.Fatal("evicted handle not closed on release")
	}
}

// T-173 → S-9.1 (ADR-0007 R-4): GetBatch returns every stored blob in
// storage order and reports missing IDs.
func TestGetBatch(t *testing.T) {
	dir := newRepo(t)
	r := openRW(t, dir, Options{TargetSize: 1 << 10}) // several packs
	defer func() { _ = r.Close() }()
	var ids []pack.ID
	want := map[pack.ID][]byte{}
	for i := range 40 {
		data := bytes.Repeat([]byte{byte(i)}, 300)
		env := data
		id := pack.ID(blake3.Sum256(data))
		if _, err := r.Put(id, pack.TypePlain, env); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		want[id] = env
	}
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	rev := slices.Clone(ids)
	slices.Reverse(rev)
	rev = append(rev, pid(99))
	var got []pack.ID
	var lastPack, lastOff uint32
	missing := 0
	err := r.GetBatch(rev, func(id pack.ID, blob []byte, typ pack.Type, err error) error {
		if err != nil {
			if !errors.Is(err, ErrNotFound) {
				t.Errorf("%s: %v", id, err)
			}
			missing++
			return nil
		}
		loc, _, _ := r.idx.Get(id)
		if loc.Pack < lastPack || (loc.Pack == lastPack && loc.Offset < lastOff) {
			t.Errorf("not in storage order at %s", id)
		}
		lastPack, lastOff = loc.Pack, loc.Offset
		if !bytes.Equal(blob, want[id]) || typ != pack.TypePlain {
			t.Errorf("%s: wrong blob", id)
		}
		got = append(got, id)
		return nil
	})
	if err != nil || len(got) != len(ids) || missing != 1 {
		t.Fatalf("err %v, got %d, missing %d", err, len(got), missing)
	}
	stop := errors.New("stop")
	if err := r.GetBatch(ids, func(pack.ID, []byte, pack.Type, error) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("fn error not returned: %v", err)
	}
	if err := r.GetBatch([]pack.ID{pid(98)}, func(pack.ID, []byte, pack.Type, error) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("fn error on missing id not returned: %v", err)
	}
}
