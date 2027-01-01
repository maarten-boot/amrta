// SPDX-License-Identifier: MIT

package backup_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/maarten-boot/amrta/internal/backup"
	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/match"
	"github.com/maarten-boot/amrta/internal/pack"
	"github.com/maarten-boot/amrta/internal/repo"
	"github.com/maarten-boot/amrta/internal/restore"
)

func backupOf(t *testing.T, r *repo.Repo, src string) crypt.BlockID {
	t.Helper()
	res, err := backup.Run(context.Background(), r, opts(r, src))
	must(t, err)
	if len(res.Errors) != 0 {
		t.Fatalf("backup errors: %v", res.Errors)
	}
	return res.Snapshot
}

func restoreTo(t *testing.T, r *repo.Repo, snap crypt.BlockID, o restore.Options) (string, *restore.Result) {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "dst")
	o.Keys = keys
	res, err := restore.Restore(context.Background(), r, snap, dst, o)
	must(t, err)
	t.Cleanup(func() { writable(dst) })
	return dst, res
}

func ino(t *testing.T, p string) uint64 {
	t.Helper()
	var st syscall.Stat_t
	must(t, syscall.Lstat(p, &st))
	return st.Ino
}

func pats(t *testing.T, p ...string) match.Set {
	t.Helper()
	s, err := match.ParseAll(p, "/")
	must(t, err)
	return s
}

// T-165 → S-1.6, S-9.4: hardlinks restored as links; symlink times set.
func TestRestoreHardlinks(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	writeFiles(t, src, map[string]string{"a/one": "shared", "b/x": "x"})
	must(t, os.Link(filepath.Join(src, "a/one"), filepath.Join(src, "a/two")))
	must(t, os.Link(filepath.Join(src, "a/one"), filepath.Join(src, "b/three")))
	must(t, os.Symlink("x", filepath.Join(src, "b/sl")))
	old := time.Date(2010, 1, 2, 3, 4, 5, 0, time.UTC)
	ts := []unix.Timespec{unix.NsecToTimespec(old.UnixNano()), unix.NsecToTimespec(old.UnixNano())}
	must(t, unix.UtimesNanoAt(unix.AT_FDCWD, filepath.Join(src, "b/sl"), ts, unix.AT_SYMLINK_NOFOLLOW))
	r := newRepo(t)
	snap := backupOf(t, r, src)
	dst, res := restoreTo(t, r, snap, restore.Options{})
	if len(res.Errors)+len(res.Warnings) != 0 || res.Linked != 2 {
		t.Fatalf("errors %v warnings %v linked %d", res.Errors, res.Warnings, res.Linked)
	}
	d := filepath.Join(dst, src)
	i := ino(t, filepath.Join(d, "a/one"))
	if ino(t, filepath.Join(d, "a/two")) != i || ino(t, filepath.Join(d, "b/three")) != i {
		t.Error("hardlinks not restored as links")
	}
	compare(t, src, d, 6)
	fi, err := os.Lstat(filepath.Join(d, "b/sl"))
	must(t, err)
	if !fi.ModTime().Equal(old) {
		t.Errorf("symlink mtime %v, want %v", fi.ModTime(), old)
	}
}

// T-166 → S-9.2: partial restore: include/exclude by snapshot path,
// ancestors created with their metadata, a member selected without its head
// gets the content.
func TestRestorePartial(t *testing.T) {
	src := makeTree(t)
	must(t, os.Chmod(filepath.Join(src, "b/c"), 0o755)) // read-only in makeTree
	must(t, os.Link(filepath.Join(src, "a/text.txt"), filepath.Join(src, "b/c/hard")))
	must(t, os.Chmod(filepath.Join(src, "b/c"), 0o555))
	old := time.Date(2003, 1, 1, 0, 0, 0, 0, time.UTC)
	must(t, os.Chtimes(filepath.Join(src, "b"), old, old))
	r := newRepo(t)
	snap := backupOf(t, r, src)
	dst, res := restoreTo(t, r, snap, restore.Options{
		Include: pats(t, filepath.Join(src, "b")+"/", "*.bin"),
		Exclude: pats(t, "d/"),
	})
	if len(res.Errors)+len(res.Warnings) != 0 {
		t.Fatalf("errors %v warnings %v", res.Errors, res.Warnings)
	}
	d := filepath.Join(dst, src)
	for p, want := range map[string]bool{
		"b/copy.txt": true, "b/c/hard": true, "a/random.bin": true,
		"a/text.txt": false, "b/c/d": false, "link": false, "a/tiny": false,
	} {
		_, err := os.Lstat(filepath.Join(d, p))
		if (err == nil) != want {
			t.Errorf("%s: exists=%v, want %v", p, err == nil, want)
		}
	}
	got, _ := os.ReadFile(filepath.Join(d, "b/c/hard"))
	want, _ := os.ReadFile(filepath.Join(src, "a/text.txt"))
	if !bytes.Equal(got, want) {
		t.Error("member restored without its head has wrong content")
	}
	if fi, err := os.Stat(filepath.Join(d, "b")); err != nil || !fi.ModTime().Equal(old) {
		t.Errorf("selected dir metadata: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(d, "a")); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("ancestor dir a: %v %v", fi, err)
	}
	// A second partial restore into the same target enters the existing
	// dirs under the default policy (crosscheck 2027-01-01-01 M-4).
	_, err := restore.Restore(context.Background(), r, snap, dst, restore.Options{Keys: keys, Include: pats(t, filepath.Join(src, "a/tiny"))})
	must(t, err)
	if _, err := os.Lstat(filepath.Join(d, "a/tiny")); err != nil {
		t.Errorf("second partial restore: %v", err)
	}
}

// T-167 → S-9.5: existing entries: refuse, skip, only changed, overwrite;
// overwrite never writes through a hardlink.
func TestRestoreExisting(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	writeFiles(t, src, map[string]string{"f": "orig", "g": "gee"})
	r := newRepo(t)
	snap := backupOf(t, r, src)
	dst, _ := restoreTo(t, r, snap, restore.Options{})
	d := filepath.Join(dst, src)
	// Change f in the target and link it from outside.
	outside := filepath.Join(t.TempDir(), "outside")
	must(t, os.WriteFile(filepath.Join(d, "f"), []byte("local edit"), 0o644))
	must(t, os.Link(filepath.Join(d, "f"), outside))
	run := func(ex restore.Existing) *restore.Result {
		res, err := restore.Restore(context.Background(), r, snap, dst, restore.Options{Keys: keys, Existing: ex})
		must(t, err)
		return res
	}
	if res := run(restore.Refuse); len(res.Errors) != 2 { // both files; the dirs are entered
		t.Errorf("refuse: errors %v", res.Errors)
	} else {
		for _, e := range res.Errors { // I-5: snapshot path once, no target path
			if !errors.Is(e.Err, restore.ErrExists) || strings.Contains(e.Error(), dst) || !strings.HasPrefix(e.Error(), src+"/") {
				t.Errorf("refuse error text %q", e.Error())
			}
		}
	}
	if res := run(restore.Skip); len(res.Errors) != 0 || res.Skipped != 2 {
		t.Errorf("skip: %+v", res)
	}
	if b, _ := os.ReadFile(filepath.Join(d, "f")); string(b) != "local edit" {
		t.Error("skip replaced a file")
	}
	var acts []restore.Action
	res, err := restore.Restore(context.Background(), r, snap, dst, restore.Options{
		Keys: keys, Existing: restore.Changed, OnAction: func(a restore.Action) { acts = append(acts, a) },
	})
	must(t, err)
	if len(res.Errors) != 0 || res.Skipped != 1 {
		t.Errorf("changed: %+v", res)
	}
	if b, _ := os.ReadFile(filepath.Join(d, "f")); string(b) != "orig" {
		t.Error("changed file not restored")
	}
	if b, _ := os.ReadFile(outside); string(b) != "local edit" {
		t.Error("restore wrote through a hardlink")
	}
	if !slices.ContainsFunc(acts, func(a restore.Action) bool { return a.Op == restore.OpOverwrite && strings.HasSuffix(a.Path, "/f") }) {
		t.Errorf("actions %v", acts)
	}
	// Overwrite: a dir in place of a file is an error, a file in place of a
	// dir is replaced.
	must(t, os.Remove(filepath.Join(d, "g")))
	must(t, os.Mkdir(filepath.Join(d, "g"), 0o755))
	if res := run(restore.Overwrite); len(res.Errors) != 1 || !errors.Is(res.Errors[0].Err, restore.ErrExists) ||
		res.Errors[0].Error() != filepath.Join(src, "g")+": exists in target as a directory" {
		t.Errorf("overwrite onto a dir: %v", res.Errors)
	}
}

// T-168 → S-9.5: dry run lists actions, writes nothing, fetches nothing.
func TestRestoreDryRun(t *testing.T) {
	src := makeTree(t)
	r := newRepo(t)
	snap := backupOf(t, r, src)
	dst := filepath.Join(t.TempDir(), "dst")
	var acts []restore.Action
	res, err := restore.Restore(context.Background(), &noChunks{r}, snap, dst, restore.Options{
		Keys: keys, DryRun: true, OnAction: func(a restore.Action) { acts = append(acts, a) },
	})
	must(t, err)
	if len(res.Errors) != 0 || res.Bytes != 0 {
		t.Fatalf("dry run: %+v", res)
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Error("dry run created the target")
	}
	if !slices.ContainsFunc(acts, func(a restore.Action) bool {
		return a.Op == restore.OpCreate && a.Path == filepath.Join(src, "a/text.txt")
	}) {
		t.Errorf("actions: %v", acts)
	}
	if !slices.ContainsFunc(acts, func(a restore.Action) bool { return a.Op == restore.OpCreate && a.Path == src }) {
		t.Error("dir creation not listed")
	}
}

// noChunks fails every chunk read: a dry run must not fetch data.
type noChunks struct{ r *repo.Repo }

func (n *noChunks) Get(id crypt.BlockID) ([]byte, pack.Type, error) {
	b, typ, err := n.r.Get(id)
	if typ == pack.TypeChunk {
		return nil, 0, errors.New("chunk fetched in dry run")
	}
	return b, typ, err
}

// T-169 → S-1.5, S-9.4: xattrs restored (skips without user xattrs).
func TestRestoreXattrs(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	writeFiles(t, src, map[string]string{"f": "x"})
	needXattrs(t, src)
	must(t, unix.Setxattr(filepath.Join(src, "f"), "user.k", []byte("v"), 0))
	must(t, unix.Setxattr(src, "user.dir", []byte("d"), 0))
	r := newRepo(t)
	snap := backupOf(t, r, src)
	dst, res := restoreTo(t, r, snap, restore.Options{})
	if len(res.Warnings)+len(res.Errors) != 0 {
		t.Fatalf("warnings %v errors %v", res.Warnings, res.Errors)
	}
	buf := make([]byte, 16)
	n, err := unix.Getxattr(filepath.Join(dst, src, "f"), "user.k", buf)
	if err != nil || string(buf[:n]) != "v" {
		t.Errorf("file xattr: %q %v", buf[:n], err)
	}
	n, err = unix.Getxattr(filepath.Join(dst, src), "user.dir", buf)
	if err != nil || string(buf[:n]) != "d" {
		t.Errorf("dir xattr: %q %v", buf[:n], err)
	}
}

// T-170 → S-1.8: sparse files restored sparse.
func TestRestoreSparse(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	must(t, os.MkdirAll(src, 0o755))
	p := filepath.Join(src, "sparse")
	fd, err := os.Create(p)
	must(t, err)
	_, err = fd.WriteAt(randData(8192, 3), 8<<20)
	must(t, err)
	must(t, fd.Truncate(32<<20))
	must(t, fd.Close())
	var st unix.Stat_t
	must(t, unix.Stat(p, &st))
	if st.Blocks*512 >= st.Size {
		t.Skip("no holes on this file system")
	}
	r := newRepo(t)
	snap := backupOf(t, r, src)
	dst, res := restoreTo(t, r, snap, restore.Options{})
	if len(res.Errors) != 0 {
		t.Fatal(res.Errors)
	}
	q := filepath.Join(dst, src, "sparse")
	must(t, unix.Stat(q, &st))
	if st.Size != 32<<20 || st.Blocks*512 >= 1<<20 {
		t.Errorf("restored size %d, %d blocks: not sparse", st.Size, st.Blocks)
	}
	a, _ := os.ReadFile(p)
	b, _ := os.ReadFile(q)
	if !bytes.Equal(a, b) {
		t.Error("content differs")
	}
}
