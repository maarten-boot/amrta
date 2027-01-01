// SPDX-License-Identifier: MIT

package browse_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/maarten-boot/amrta/internal/backup"
	"github.com/maarten-boot/amrta/internal/browse"
	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/format"
	"github.com/maarten-boot/amrta/internal/match"
	"github.com/maarten-boot/amrta/internal/pack"
	"github.com/maarten-boot/amrta/internal/repo"
	"github.com/maarten-boot/amrta/internal/restore"
)

var keys = crypt.Derive(crypt.MasterKey{11})

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for n, d := range files {
		p := filepath.Join(root, n)
		must(t, os.MkdirAll(filepath.Dir(p), 0o755))
		must(t, os.WriteFile(p, []byte(d), 0o644))
	}
}

func snap(t *testing.T, r *repo.Repo, src string) crypt.BlockID {
	t.Helper()
	res, err := backup.Run(context.Background(), r, backup.Options{Keys: keys, Config: r.Config(), Paths: []string{src}, Hostname: "h"})
	must(t, err)
	s, err := restore.LoadSnapshot(r, keys, res.Snapshot)
	must(t, err)
	return s.Root
}

func setup(t *testing.T) (*repo.Repo, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "repo")
	must(t, repo.Init(dir, format.NewConfig(repo.NewRepoID(), time.Now().UnixNano())))
	r, err := repo.Open(dir, repo.Options{})
	must(t, err)
	t.Cleanup(func() { _ = r.Close() })
	return r, filepath.Join(t.TempDir(), "src")
}

// T-175 → S-9.6: find by pattern, pruned walk.
func TestFind(t *testing.T) {
	r, src := setup(t)
	write(t, src, map[string]string{"a/x.txt": "1", "a/b/y.txt": "2", "c/z.log": "3", "c/d/keep": "4"})
	root := snap(t, r, src)
	pats, err := match.ParseAll([]string{"*.txt", filepath.Join(src, "c") + "/"}, "/")
	must(t, err)
	var got []string
	must(t, browse.Find(r, keys, root, pats, func(p string, _ *format.Entry) error {
		got = append(got, p)
		return nil
	}))
	want := []string{filepath.Join(src, "a/b/y.txt"), filepath.Join(src, "a/x.txt"), filepath.Join(src, "c")}
	if !slices.Equal(got, want) {
		t.Errorf("find = %v, want %v", got, want)
	}
	stop := errors.New("stop")
	if err := browse.Find(r, keys, root, pats, func(string, *format.Entry) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("fn error: %v", err)
	}
	if err := browse.Find(r, keys, crypt.BlockID{1}, pats, func(string, *format.Entry) error { return nil }); err == nil {
		t.Error("bad root accepted")
	}
}

// T-176 → S-9.6: diff reports added, removed, content and metadata changes,
// type changes, and skips equal subtrees without loading them.
func TestDiff(t *testing.T) {
	r, src := setup(t)
	write(t, src, map[string]string{"same/f": "s", "mod": "old", "meta": "m", "gone/inner": "g", "typechg": "file"})
	a := snap(t, r, src)
	must(t, os.WriteFile(filepath.Join(src, "mod"), []byte("new content"), 0o644))
	must(t, os.Chmod(filepath.Join(src, "meta"), 0o600))
	must(t, os.RemoveAll(filepath.Join(src, "gone")))
	must(t, os.Remove(filepath.Join(src, "typechg")))
	must(t, os.Mkdir(filepath.Join(src, "typechg"), 0o755))
	write(t, src, map[string]string{"new/deep/n": "n"})
	b := snap(t, r, src)

	var sameID crypt.BlockID
	pats, _ := match.ParseAll([]string{filepath.Join(src, "same")}, "/")
	must(t, browse.Find(r, keys, a, pats, func(_ string, e *format.Entry) error { sameID = e.Subtree; return nil }))
	cs := &countingSource{r: r, got: map[crypt.BlockID]bool{}}
	var got []string
	must(t, browse.Diff(cs, keys, a, b, func(c browse.Change) error {
		rel, _ := filepath.Rel(src, c.Path)
		got = append(got, string(c.Op)+" "+rel)
		return nil
	}))
	want := []string{"- gone", "- gone/inner", "m meta", "M mod", "+ new", "+ new/deep", "+ new/deep/n", "- typechg", "+ typechg"}
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("missing %q in %v", w, got)
		}
	}
	if slices.ContainsFunc(got, func(s string) bool { return s == "m same" || s == "M same/f" || s == "+ typechg/x" }) {
		t.Errorf("unchanged reported: %v", got)
	}
	if sameID == (crypt.BlockID{}) || cs.got[sameID] {
		t.Error("equal subtree loaded (or not found)")
	}
	if err := browse.Diff(r, keys, a, a, func(browse.Change) error { t.Error("change in self-diff"); return nil }); err != nil {
		t.Error(err)
	}
	stop := errors.New("stop")
	if err := browse.Diff(r, keys, a, b, func(browse.Change) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("fn error: %v", err)
	}
	if err := browse.Diff(r, keys, a, crypt.BlockID{1}, func(browse.Change) error { return nil }); err == nil {
		t.Error("bad tree accepted")
	}
}

// countingSource records every block fetched.
type countingSource struct {
	r   *repo.Repo
	got map[crypt.BlockID]bool
}

func (c *countingSource) Get(id crypt.BlockID) ([]byte, pack.Type, error) {
	c.got[id] = true
	return c.r.Get(id)
}
