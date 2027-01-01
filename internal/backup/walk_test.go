// SPDX-License-Identifier: MIT

package backup_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/maarten-boot/amrta/internal/backup"
	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/format"
	"github.com/maarten-boot/amrta/internal/match"
	"github.com/maarten-boot/amrta/internal/repo"
	"github.com/maarten-boot/amrta/internal/restore"
)

// listSnapshot returns every path in a snapshot with its entry.
func listSnapshot(t *testing.T, r *repo.Repo, snap crypt.BlockID) map[string]format.Entry {
	t.Helper()
	s, err := restore.LoadSnapshot(r, keys, snap)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]format.Entry{}
	var walk func(id crypt.BlockID, dir string)
	walk = func(id crypt.BlockID, dir string) {
		tr, err := restore.LoadTree(r, keys, id)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range tr.Entries {
			p := filepath.Join(dir, string(e.Name))
			out[p] = e
			if e.Type == format.TypeDir {
				walk(e.Subtree, p)
			}
		}
	}
	walk(s.Root, "/")
	return out
}

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, data := range files {
		p := filepath.Join(root, name)
		must(t, os.MkdirAll(filepath.Dir(p), 0o755))
		must(t, os.WriteFile(p, []byte(data), 0o644))
	}
}

func checkPaths(t *testing.T, got map[string]format.Entry, root string, want, notWant []string) {
	t.Helper()
	for _, p := range want {
		if _, ok := got[filepath.Join(root, p)]; !ok {
			t.Errorf("%s missing", p)
		}
	}
	for _, p := range notWant {
		if _, ok := got[filepath.Join(root, p)]; ok {
			t.Errorf("%s present, should be excluded", p)
		}
	}
}

// T-152 → S-1.2: excludes, .amrtaignore, CACHEDIR.TAG, skip paths (ADR-0007 W-1, W-2).
func TestExcludes(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	writeFiles(t, src, map[string]string{
		"keep.txt":                 "k",
		"a.o":                      "obj",
		"sub/b.o":                  "obj",
		"sub/keep.c":               "c",
		"build/out":                "x",
		"buildfile":                "file named like the dir pattern",
		"proj/.amrtaignore":        "# local rules\n*.tmp\n/only-here\n",
		"proj/x.tmp":               "t",
		"proj/deep/y.tmp":          "t",
		"proj/only-here":           "o",
		"proj/deep/only-here":      "kept: anchored to proj",
		"other/z.tmp":              "kept: rule is only under proj",
		"cache/CACHEDIR.TAG":       "Signature: 8a477f597d28d172789f06886806bc55\n# cache\n",
		"cache/blob":               "cached",
		"fakecache/CACHEDIR.TAG":   "not a signature",
		"fakecache/blob":           "kept",
		"repo/config":              "the repository itself",
		"start-excluded/inner.txt": "kept: start points are never excluded",
	})
	must(t, os.Symlink("build", filepath.Join(src, "linkdir")))
	r := newRepo(t)
	ex, err := match.ParseAll([]string{"*.o", "build/", "linkdir/", "start-excluded"}, "/")
	must(t, err)
	o := opts(r, src, filepath.Join(src, "start-excluded"))
	o.Excludes, o.IgnoreFile, o.ExcludeCaches = ex, ".amrtaignore", true
	o.SkipPaths = []string{filepath.Join(src, "repo")}
	res, err := backup.Run(context.Background(), r, o)
	must(t, err)
	if len(res.Errors) != 0 {
		t.Fatalf("errors: %v", res.Errors)
	}
	got := listSnapshot(t, r, res.Snapshot)
	checkPaths(t, got, src,
		[]string{
			"keep.txt", "sub/keep.c", "buildfile", "linkdir", "proj/.amrtaignore", "proj/deep/only-here", "other/z.tmp",
			"cache", "cache/CACHEDIR.TAG", "fakecache/blob", "start-excluded/inner.txt",
		},
		[]string{"a.o", "sub/b.o", "build", "proj/x.tmp", "proj/deep/y.tmp", "proj/only-here", "cache/blob", "repo"})
}

// T-152: a bad ignore file is reported (exit 1) and the rest is backed up.
func TestBadIgnoreFile(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	writeFiles(t, src, map[string]string{".amrtaignore": "ok\n!neg\n", "ok": "x", "f": "y"})
	r := newRepo(t)
	o := opts(r, src)
	o.IgnoreFile = ".amrtaignore"
	res, err := backup.Run(context.Background(), r, o)
	must(t, err)
	if len(res.Errors) != 1 || !strings.Contains(res.Errors[0].Error(), ".amrtaignore:2") {
		t.Fatalf("errors: %v", res.Errors)
	}
	checkPaths(t, listSnapshot(t, r, res.Snapshot), src, []string{"ok", "f"}, nil)
}

// T-153 → S-1.2: default skips are recorded as empty dirs when reached, but
// honoured as start points (ADR-0007 W-1).
func TestDefaultSkips(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	writeFiles(t, src, map[string]string{"proc/self": "p", "tmp/x": "t", "tmp/y/z": "t", "etc/conf": "c"})
	defer backup.SetDefaultSkips([]string{filepath.Join(src, "proc"), filepath.Join(src, "tmp")})()
	r := newRepo(t)
	res, err := backup.Run(context.Background(), r, opts(r, src, filepath.Join(src, "tmp", "y")))
	must(t, err)
	got := listSnapshot(t, r, res.Snapshot)
	checkPaths(t, got, src, []string{"proc", "tmp", "etc/conf", "tmp/y/z"}, []string{"proc/self", "tmp/x"})
	var names []string
	for p := range got {
		names = append(names, p)
	}
	slices.Sort(names)
	if got[filepath.Join(src, "proc")].Type != format.TypeDir {
		t.Errorf("proc not kept as dir: %v", names)
	}
}
