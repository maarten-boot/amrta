// SPDX-License-Identifier: MIT

package backup_test

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/maarten-boot/amrta/internal/backup"
	"github.com/maarten-boot/amrta/internal/cache"
	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/repo"
	"github.com/maarten-boot/amrta/internal/restore"
)

// readCounter counts file reads through the after-read hook.
func readCounter(t *testing.T) func() map[string]int {
	t.Helper()
	var mu sync.Mutex
	m := map[string]int{}
	t.Cleanup(backup.SetAfterRead(func(p string) {
		mu.Lock()
		m[p]++
		mu.Unlock()
	}))
	return func() map[string]int {
		mu.Lock()
		defer mu.Unlock()
		out := m
		m = map[string]int{}
		return out
	}
}

// later puts the backup start an hour ahead, so files written by the test
// are outside the racy-mtime window.
func later() time.Time { return time.Now().Add(time.Hour) }

// T-161 → S-5.1, S-20.4: unchanged files come from the cache without being
// read; changed files are read; deleted files are pruned (ADR-0007 K-1).
func TestCacheSkipsUnchanged(t *testing.T) {
	src := makeTree(t)
	r := newRepo(t)
	c, err := cache.Open(filepath.Join(t.TempDir(), "cache"))
	must(t, err)
	defer func() { _ = c.Close() }()
	reads := readCounter(t)
	o := opts(r, src)
	o.Cache, o.Now = c, later
	res1, err := backup.Run(context.Background(), r, o)
	must(t, err)
	n1 := len(reads())
	if n1 == 0 || res1.Cached != 0 {
		t.Fatalf("first run: %d reads, %d cached", n1, res1.Cached)
	}
	res2, err := backup.Run(context.Background(), r, o)
	must(t, err)
	if got := reads(); len(got) != 0 || res2.Cached != uint64(n1) {
		t.Fatalf("second run read %v, cached %d of %d", got, res2.Cached, n1)
	}
	if res2.Snapshot == res1.Snapshot || res2.Stats.Bytes != res1.Stats.Bytes {
		t.Errorf("stats differ: %d vs %d bytes", res2.Stats.Bytes, res1.Stats.Bytes)
	}
	if subtree(t, r, res1.Snapshot, src) != subtree(t, r, res2.Snapshot, src) {
		t.Error("cached run produced a different tree")
	}
	// Change one file, delete another.
	must(t, os.WriteFile(filepath.Join(src, "a/tiny"), []byte("changed"), 0o644))
	must(t, os.Remove(filepath.Join(src, "name with spaces")))
	res3, err := backup.Run(context.Background(), r, o)
	must(t, err)
	if got := reads(); len(got) != 1 || got[filepath.Join(src, "a/tiny")] != 1 {
		t.Errorf("third run read %v", got)
	}
	if res3.Pruned != 1 {
		t.Errorf("pruned %d, want 1 (run1 %d run2 %d); warnings %v", res3.Pruned, res1.Pruned, res2.Pruned, res3.Warnings)
	}
	dst := filepath.Join(t.TempDir(), "dst")
	_, err = restore.Restore(context.Background(), r, res3.Snapshot, dst, restore.Options{Keys: keys})
	must(t, err)
	compare(t, src, filepath.Join(dst, src), 10)
}

// T-161: files changed within the racy-mtime window are not cached.
func TestCacheRacyMtime(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	writeFiles(t, src, map[string]string{"new": "just written"})
	r := newRepo(t)
	c, err := cache.Open(filepath.Join(t.TempDir(), "cache"))
	must(t, err)
	defer func() { _ = c.Close() }()
	reads := readCounter(t)
	o := opts(r, src)
	o.Cache = c // real clock: the file is younger than 1 s
	for range 2 {
		_, err := backup.Run(context.Background(), r, o)
		must(t, err)
		if got := reads(); len(got) != 1 {
			t.Fatalf("reads %v: racy file must be read every run", got)
		}
	}
}

// lying reports every ID of the hit batch as missing, simulating lost
// chunks; later single-ID queries (the re-read) are answered truthfully.
type lying struct {
	*repo.Repo
	lied bool
}

func (l *lying) Missing(ids []crypt.BlockID) ([]crypt.BlockID, error) {
	if !l.lied {
		l.lied = true
		return ids, nil
	}
	return l.Repo.Missing(ids)
}

// T-162 → S-5.1: a cache hit whose chunk is gone from the store is read
// again.
func TestCacheChunkGone(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	writeFiles(t, src, map[string]string{"f": "data"})
	r := newRepo(t)
	c, err := cache.Open(filepath.Join(t.TempDir(), "cache"))
	must(t, err)
	defer func() { _ = c.Close() }()
	reads := readCounter(t)
	o := opts(r, src)
	o.Cache, o.Now = c, later
	_, err = backup.Run(context.Background(), r, o)
	must(t, err)
	reads()
	s := &lying{Repo: r}
	res, err := backup.Run(context.Background(), s, o)
	must(t, err)
	if got := reads(); len(got) != 1 || res.Cached != 0 || !s.lied {
		t.Fatalf("reads %v cached %d lied %v", got, res.Cached, s.lied)
	}
}

// T-163 → S-5.2: without a cache, the parent snapshot supplies unchanged
// files (size, mtime, ctime); another chunk mode means reading again.
func TestParentFallback(t *testing.T) {
	src := makeTree(t)
	r := newRepo(t)
	reads := readCounter(t)
	o := opts(r, src)
	res1, err := backup.Run(context.Background(), r, o)
	must(t, err)
	n := len(reads())
	s, err := restore.LoadSnapshot(r, keys, res1.Snapshot)
	must(t, err)
	o.Parent = &backup.Parent{Src: r, Root: s.Root}
	res2, err := backup.Run(context.Background(), r, o)
	must(t, err)
	if got := reads(); len(got) != 0 || res2.Cached != uint64(n) {
		t.Fatalf("parent run read %v, cached %d of %d", got, res2.Cached, n)
	}
	if subtree(t, r, res1.Snapshot, src) != subtree(t, r, res2.Snapshot, src) {
		t.Error("parent run produced a different tree")
	}
	o.Mode = crypt.Shared
	res3, err := backup.Run(context.Background(), r, o)
	must(t, err)
	if got := reads(); len(got) != n-1 || res3.Cached != 1 { // the empty file has no chunks
		t.Errorf("shared run: %d reads, %d cached", len(got), res3.Cached)
	}
	// A damaged parent root only disables the fallback.
	o.Mode, o.Parent = crypt.Full, &backup.Parent{Src: r, Root: crypt.BlockID{1}}
	_, err = backup.Run(context.Background(), r, o)
	must(t, err)
	if got := reads(); len(got) != n {
		t.Errorf("bad parent: %d reads", len(got))
	}
}
