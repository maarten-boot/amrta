// SPDX-License-Identifier: MIT

package backup_test

import (
	"bytes"
	"context"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/maarten-boot/amrta/internal/backup"
	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/format"
	"github.com/maarten-boot/amrta/internal/pack"
	"github.com/maarten-boot/amrta/internal/repo"
	"github.com/maarten-boot/amrta/internal/restore"
)

var keys = crypt.Derive(crypt.MasterKey{42})

func randData(n int, seed uint64) []byte {
	b := make([]byte, n)
	r := rand.New(rand.NewPCG(seed, seed))
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

// makeTree builds a sample source tree and returns its root.
func makeTree(t *testing.T) string {
	t.Helper()
	src := filepath.Join(t.TempDir(), "src")
	text := bytes.Repeat([]byte("the quick brown fox jumps over the lazy dog\n"), 20000)
	files := map[string][]byte{
		"a/text.txt":           text,
		"a/random.bin":         randData(3<<20, 1),
		"a/empty":              nil,
		"a/tiny":               []byte("x"),
		"b/c/d/deep.txt":       []byte("deep"),
		"b/copy.txt":           text, // duplicate content
		"name with spaces":     []byte("ok"),
		"\xff\xfe-binary-name": []byte("non-UTF-8 name"),
	}
	for name, data := range files {
		p := filepath.Join(src, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	must(t, os.Symlink("a/text.txt", filepath.Join(src, "link")))
	must(t, os.Symlink("/nonexistent/target", filepath.Join(src, "dangling")))
	must(t, os.MkdirAll(filepath.Join(src, "emptydir"), 0o755))
	must(t, syscall.Mkfifo(filepath.Join(src, "fifo"), 0o600))
	must(t, os.Chmod(filepath.Join(src, "a/tiny"), 0o4750))
	must(t, os.Chmod(filepath.Join(src, "b/c"), 0o555))
	old := time.Date(2001, 2, 3, 4, 5, 6, 7, time.UTC)
	must(t, os.Chtimes(filepath.Join(src, "a/text.txt"), old, old))
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(src, "b/c"), 0o755) })
	return src
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newRepo(t *testing.T) *repo.Repo {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "repo")
	must(t, repo.Init(dir, format.NewConfig(repo.NewRepoID(), time.Now().UnixNano())))
	r, err := repo.Open(dir, repo.Options{TargetSize: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func opts(r *repo.Repo, paths ...string) backup.Options {
	return backup.Options{Keys: keys, Config: r.Config(), Paths: paths, Hostname: "test", Program: "amrta-test", MaxInFlight: 1 << 20}
}

// compare walks src and checks that dst holds the same tree (content, type,
// mode, mtime for files and dirs, symlink targets).
func compare(t *testing.T, src, dst string, minEntries int) {
	t.Helper()
	t.Cleanup(func() { writable(dst) })
	n := 0
	err := filepath.Walk(src, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		q := filepath.Join(dst, rel)
		gi, err := os.Lstat(q)
		if err != nil {
			t.Errorf("%s: missing in restore: %v", rel, err)
			return nil
		}
		n++
		if fi.Mode() != gi.Mode() {
			t.Errorf("%s: mode %v, restored %v", rel, fi.Mode(), gi.Mode())
		}
		switch {
		case fi.Mode().IsRegular():
			a, _ := os.ReadFile(p)
			b, _ := os.ReadFile(q)
			if !bytes.Equal(a, b) {
				t.Errorf("%s: content differs", rel)
			}
			if !fi.ModTime().Equal(gi.ModTime()) {
				t.Errorf("%s: mtime %v, restored %v", rel, fi.ModTime(), gi.ModTime())
			}
		case fi.IsDir():
			if rel != "." && !fi.ModTime().Equal(gi.ModTime()) {
				t.Errorf("%s: dir mtime %v, restored %v", rel, fi.ModTime(), gi.ModTime())
			}
		case fi.Mode()&os.ModeSymlink != 0:
			a, _ := os.Readlink(p)
			b, _ := os.Readlink(q)
			if a != b {
				t.Errorf("%s: link %q, restored %q", rel, a, b)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n < minEntries {
		t.Fatalf("only %d entries compared", n)
	}
}

// T-137, T-138: backup → restore identical; second backup stores no new chunk.
func TestBackupRestore(t *testing.T) {
	for _, mode := range []crypt.Mode{crypt.Full, crypt.Shared} {
		t.Run(mode.String(), func(t *testing.T) {
			src := makeTree(t)
			r := newRepo(t)
			o := opts(r, src)
			o.Mode = mode
			res, err := backup.Run(context.Background(), r, o)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Errors) != 0 || res.Stats.Files != 8 || res.Stats.NewChunks == 0 {
				t.Fatalf("result %+v", res)
			}
			// Duplicate file content is stored once: fewer chunks than referenced.
			dst := filepath.Join(t.TempDir(), "dst")
			rres, err := restore.Restore(context.Background(), r, res.Snapshot, dst, restore.Options{Keys: keys})
			if err != nil || len(rres.Errors) != 0 {
				t.Fatalf("restore: %v %v", err, rres.Errors)
			}
			compare(t, src, filepath.Join(dst, src), 15)
			if rres.Bytes != res.Stats.Bytes {
				t.Fatalf("restored %d bytes, backed up %d", rres.Bytes, res.Stats.Bytes)
			}

			res2, err := backup.Run(context.Background(), r, o)
			if err != nil {
				t.Fatal(err)
			}
			if res2.Stats.NewChunks != 0 {
				t.Fatalf("second backup stored %d new chunks", res2.Stats.NewChunks)
			}
			if a, b := subtree(t, r, res.Snapshot, src), subtree(t, r, res2.Snapshot, src); a != b {
				t.Fatal("unchanged start point got a new tree ID")
			}
			refs, _ := r.Snapshots(nil)
			if len(refs) != 2 || refs[1].ID != res2.Snapshot || refs[1].RefList != res2.RefList {
				t.Fatalf("snapshot refs %+v", refs)
			}
			v, err := restore.Verify(context.Background(), r, res2.Snapshot, restore.Options{Keys: keys})
			if err != nil || len(v.Errors) != 0 || v.Bytes != res.Stats.Bytes {
				t.Fatalf("verify: %v %+v", err, v)
			}
			rep, err := r.Check()
			if err != nil || !rep.OK() {
				t.Fatalf("check: %v %v", err, rep)
			}
		})
	}
}

// Start points below / get intermediate dirs with metadata; nested start
// points are walked once, through their parent.
func TestMultiplePaths(t *testing.T) {
	src := makeTree(t)
	r := newRepo(t)
	paths := []string{filepath.Join(src, "a"), filepath.Join(src, "b", "c"), filepath.Join(src, "b", "c", "d"), filepath.Join(src, "link")}
	res, err := backup.Run(context.Background(), r, opts(r, paths...))
	if err != nil || len(res.Errors) != 0 {
		t.Fatalf("%v %v", err, res)
	}
	s, _ := restore.LoadSnapshot(r, keys, res.Snapshot)
	if len(s.Paths) != 4 { // nested start points are recorded too (ADR-0007 W-1)
		t.Fatalf("paths %q", s.Paths)
	}
	dst := filepath.Join(t.TempDir(), "dst")
	if _, err := restore.Restore(context.Background(), r, res.Snapshot, dst, restore.Options{Keys: keys}); err != nil {
		t.Fatal(err)
	}
	compare(t, filepath.Join(src, "a"), filepath.Join(dst, src, "a"), 5)
	t.Cleanup(func() { writable(dst) })
	if _, err := os.Stat(filepath.Join(dst, src, "b", "copy.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("sibling of a start point was backed up")
	}
	if _, err := os.Stat(filepath.Join(dst, src, "b", "c", "d", "deep.txt")); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(filepath.Join(dst, src, "b", "c"), 0o755)
}

// S-1.11: unreadable entries are reported, the backup continues.
func TestUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	src := makeTree(t)
	secret := filepath.Join(src, "a", "secret")
	must(t, os.WriteFile(secret, []byte("s"), 0o000))
	r := newRepo(t)
	res, err := backup.Run(context.Background(), r, opts(r, src, "/nonexistent-amrta-path"))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Errors) != 2 || res.Stats.Errors != 2 {
		t.Fatalf("errors %v", res.Errors)
	}
	dst := filepath.Join(t.TempDir(), "dst")
	if _, err := restore.Restore(context.Background(), r, res.Snapshot, dst, restore.Options{Keys: keys}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { writable(dst) })
	if _, err := os.Stat(filepath.Join(dst, secret)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unreadable file in snapshot")
	}
}

// T-45: a tampered chunk makes restore report an integrity error.
func TestTamperedChunk(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	must(t, os.MkdirAll(src, 0o755))
	must(t, os.WriteFile(filepath.Join(src, "f"), []byte("precious data"), 0o644))
	r := newRepo(t)
	res, err := backup.Run(context.Background(), r, opts(r, src))
	if err != nil {
		t.Fatal(err)
	}
	evil := &tamper{Repo: r}
	_, err = restore.Verify(context.Background(), evil, res.Snapshot, restore.Options{Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	v, _ := restore.Verify(context.Background(), evil, res.Snapshot, restore.Options{Keys: keys})
	if len(v.Errors) != 1 || !strings.Contains(v.Errors[0].Error(), "authentication failed") {
		t.Fatalf("tamper not detected: %+v", v.Errors)
	}
	dst := filepath.Join(t.TempDir(), "dst")
	rr, _ := restore.Restore(context.Background(), evil, res.Snapshot, dst, restore.Options{Keys: keys})
	if len(rr.Errors) != 1 {
		t.Fatalf("restore errors %v", rr.Errors)
	}
	if _, err := restore.Verify(context.Background(), r, res.Snapshot, restore.Options{Keys: crypt.Derive(crypt.MasterKey{1})}); err == nil {
		t.Fatal("wrong key opened snapshot")
	}
}

// subtree returns the tree ID of absolute path p in a snapshot.
func subtree(t *testing.T, r *repo.Repo, snap crypt.BlockID, p string) crypt.BlockID {
	t.Helper()
	s, err := restore.LoadSnapshot(r, keys, snap)
	if err != nil {
		t.Fatal(err)
	}
	id := s.Root
	for _, name := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		tree, err := restore.LoadTree(r, keys, id)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, e := range tree.Entries {
			if string(e.Name) == name {
				id, found = e.Subtree, true
			}
		}
		if !found {
			t.Fatalf("%s: %s not in tree", p, name)
		}
	}
	return id
}

// writable makes a restored tree removable by t.TempDir cleanup.
func writable(dir string) {
	_ = filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err == nil && fi.IsDir() {
			_ = os.Chmod(p, 0o755)
		}
		return nil
	})
}

// tamper flips a bit in every chunk it serves. It holds the repo in a
// named field, so the repo's GetBatch is not promoted past Get.
type tamper struct{ Repo *repo.Repo }

func (t *tamper) Get(id crypt.BlockID) ([]byte, pack.Type, error) {
	b, typ, err := t.Repo.Get(id)
	if err == nil && typ == pack.TypeChunk {
		b = bytes.Clone(b)
		b[len(b)-1] ^= 1
	}
	return b, typ, err
}

func TestOptionsAndCancel(t *testing.T) {
	r := newRepo(t)
	bad := []backup.Options{
		{},
		{Keys: keys, Config: r.Config()},
		{Keys: keys, Config: r.Config(), Paths: []string{"relative"}},
		{Keys: keys, Config: r.Config(), Paths: []string{"/"}, Mode: crypt.Meta},
	}
	for i, o := range bad {
		if _, err := backup.Run(context.Background(), r, o); err == nil {
			t.Errorf("options %d accepted", i)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := backup.Run(ctx, r, opts(r, makeTree(t))); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled run err = %v", err)
	}
}

func TestRestoreOverwrite(t *testing.T) {
	src := makeTree(t)
	r := newRepo(t)
	res, err := backup.Run(context.Background(), r, opts(r, src))
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "dst")
	o := restore.Options{Keys: keys}
	if _, err := restore.Restore(context.Background(), r, res.Snapshot, dst, o); err != nil {
		t.Fatal(err)
	}
	writable(dst)
	again, _ := restore.Restore(context.Background(), r, res.Snapshot, dst, o)
	if len(again.Errors) == 0 {
		t.Fatal("restore over existing files did not refuse")
	}
	o.Existing = restore.Overwrite
	must(t, os.WriteFile(filepath.Join(dst, src, "a", "tiny"), []byte("changed"), 0o644))
	ow, err := restore.Restore(context.Background(), r, res.Snapshot, dst, o)
	if err != nil || len(ow.Errors) != 0 {
		t.Fatalf("overwrite: %v %v", err, ow.Errors)
	}
	compare(t, src, filepath.Join(dst, src), 15)
}

// BenchmarkBackup measures first-backup throughput on 64 MiB of mixed data
// (half compressible text, half random) — T-110 partial, S-20.4.
func BenchmarkBackup(b *testing.B) {
	src := filepath.Join(b.TempDir(), "src")
	_ = os.MkdirAll(src, 0o755)
	text := bytes.Repeat([]byte("lorem ipsum dolor sit amet, consectetur adipiscing elit\n"), 1<<20/56)
	for i := range 32 {
		data := randData(1<<20, uint64(i))
		if i%2 == 0 {
			data = append(bytes.Clone(text), byte(i))
		}
		_ = os.WriteFile(filepath.Join(src, "f"+string(rune('a'+i%26))+string(rune('a'+i/26))), bytes.Repeat(data, 2), 0o644)
	}
	b.SetBytes(64 << 20)
	for b.Loop() {
		dir := filepath.Join(b.TempDir(), "repo")
		_ = repo.Init(dir, format.NewConfig(repo.NewRepoID(), 1))
		r, _ := repo.Open(dir, repo.Options{})
		if _, err := backup.Run(context.Background(), r, backup.Options{Keys: keys, Config: r.Config(), Paths: []string{src}}); err != nil {
			b.Fatal(err)
		}
		_ = r.Close()
	}
}
