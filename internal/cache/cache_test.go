// SPDX-License-Identifier: MIT

package cache

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/cockroachdb/pebble/v2"

	"github.com/maarten-boot/amrta/internal/classify"
	"github.com/maarten-boot/amrta/internal/format"
	"github.com/maarten-boot/amrta/internal/hash"
)

func open(t *testing.T, dir string) *Cache {
	t.Helper()
	c, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// T-160 → S-5.1, S-5.2: lookup, match, generations, prune below roots,
// version wipe, CACHEDIR.TAG.
func TestCache(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "c")
	c := open(t, dir)
	e := &Entry{Dev: 1, Ino: 2, Size: 3, MtimeNs: 4, CtimeNs: 5, Class: classify.Default, FileKey: hash.Sum([]byte("abc"))}
	for _, p := range []string{"/a/x", "/a/y", "/a-b/z", "/b/w"} {
		if err := c.Put(p, &Entry{Dev: e.Dev, Ino: e.Ino, Size: e.Size, MtimeNs: e.MtimeNs, CtimeNs: e.CtimeNs, Class: e.Class, FileKey: e.FileKey}); err != nil {
			t.Fatal(err)
		}
	}
	if c.Lookup("/a/x") != nil {
		t.Error("unflushed entry visible") // batched: visible after Flush
	}
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	got := c.Lookup("/a/x")
	if got == nil || !got.Matches(1, 2, 3, 4, 5) || got.Matches(1, 2, 3, 4, 6) || got.FileKey != e.FileKey {
		t.Fatalf("lookup: %+v", got)
	}
	if _, err := c.Prune([]string{"/a"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, TagName)); err != nil || string(b) != TagContent {
		t.Errorf("tag: %q %v", b, err)
	}

	// Run 2 sees only /a/x: /a/y is pruned; /a-b and /b are outside the root.
	c = open(t, dir)
	if c.gen != 2 {
		t.Fatalf("gen %d", c.gen)
	}
	if err := c.Put("/a/x", c.Lookup("/a/x")); err != nil {
		t.Fatal(err)
	}
	n, err := c.Prune([]string{"/a"})
	if err != nil || n != 1 {
		t.Fatalf("prune: %d %v", n, err)
	}
	for p, want := range map[string]bool{"/a/x": true, "/a/y": false, "/a-b/z": true, "/b/w": true} {
		if (c.Lookup(p) != nil) != want {
			t.Errorf("%s present=%v, want %v", p, !want, want)
		}
	}
	// Next run on the same open cache: new generation; root "/" covers
	// everything.
	if c.gen != 3 {
		t.Fatalf("gen after prune %d", c.gen)
	}
	if err := c.Put("/a/x", c.Lookup("/a/x")); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Prune([]string{"/"}); err != nil || n != 2 {
		t.Errorf("prune /: %d %v", n, err)
	}
	if c.Lookup("/a/x") == nil {
		t.Error("entry of this run pruned")
	}
	// Garbage value counts as absent.
	if err := c.db.Set(key("/junk"), []byte{0xff, 0x00}, pebble.Sync); err != nil {
		t.Fatal(err)
	}
	if c.Lookup("/junk") != nil {
		t.Error("garbage decoded")
	}
	// Version change wipes.
	if err := c.db.Set(keyVersion, []byte{99}, pebble.Sync); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	c = open(t, dir)
	defer func() { _ = c.Close() }()
	if c.Lookup("/a/x") != nil || c.gen != 1 {
		t.Errorf("not wiped: gen %d", c.gen)
	}
}

func TestOpenError(t *testing.T) {
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(f, "sub")); err == nil {
		t.Error("opened below a file")
	}
}

// T-180 → S-5.1: entries outside the current roots survive KeepRuns unseen
// runs, then go; undecodable entries go at the next prune.
func TestPruneOld(t *testing.T) {
	old := KeepRuns
	KeepRuns = 3
	t.Cleanup(func() { KeepRuns = old })
	dir := filepath.Join(t.TempDir(), "c")
	c := open(t, dir)
	put := func(p string) {
		t.Helper()
		if err := c.Put(p, &Entry{Size: 1, FileKey: hash.Sum([]byte(p))}); err != nil {
			t.Fatal(err)
		}
	}
	put("/old/f")
	if _, err := c.Prune([]string{"/old"}); err != nil { // run 1
		t.Fatal(err)
	}
	if err := c.db.Set(key("/junk"), []byte{0xff, 0x00}, pebble.Sync); err != nil {
		t.Fatal(err)
	}
	for run := 2; run <= 5; run++ {
		if run == 3 { // the generation survives a reopen
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			c = open(t, dir)
		}
		put("/new/g")
		n, err := c.Prune([]string{"/new"})
		if err != nil {
			t.Fatal(err)
		}
		want := map[int]int{2: 1, 5: 1}[run] // junk at run 2, /old/f at run 5
		if n != want {
			t.Errorf("run %d: pruned %d, want %d", run, n, want)
		}
		if got := c.Lookup("/old/f") != nil; got != (run < 5) {
			t.Errorf("run %d: /old/f present=%v", run, got)
		}
		if c.Lookup("/new/g") == nil {
			t.Errorf("run %d: current entry pruned", run)
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
}

// BenchmarkPrune scans 100 000 entries, half below the root.
func BenchmarkPrune(b *testing.B) {
	c, err := Open(filepath.Join(b.TempDir(), "c"))
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	ch := make([]format.ChunkRef, 4)
	for i := range 100_000 {
		p := fmt.Sprintf("/%c/d%03d/f%05d", "ab"[i%2], i%1000, i)
		if err := c.Put(p, &Entry{Size: 1, Chunks: ch}); err != nil {
			b.Fatal(err)
		}
	}
	if err := c.Flush(); err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		c.gen = 1 // the Put generation: every entry current, measure the scan
		if n, err := c.Prune([]string{"/a"}); err != nil || n != 0 {
			b.Fatal(n, err)
		}
	}
}
