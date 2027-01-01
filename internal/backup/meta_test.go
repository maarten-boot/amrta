// SPDX-License-Identifier: MIT

package backup_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/maarten-boot/amrta/internal/backup"
	"github.com/maarten-boot/amrta/internal/format"
)

// needXattrs skips when the test file system has no user xattrs.
func needXattrs(t *testing.T, dir string) {
	t.Helper()
	p := filepath.Join(dir, ".xattr-probe")
	must(t, os.WriteFile(p, nil, 0o600))
	defer func() { _ = os.Remove(p) }()
	if err := unix.Setxattr(p, "user.probe", []byte("1"), 0); err != nil {
		t.Skipf("no user xattrs on %s: %v", dir, err)
	}
}

// T-155 → S-1.5: xattrs and POSIX ACLs recorded raw, sorted, symlinks not
// followed (ADR-0007 M-1).
func TestXattrs(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	writeFiles(t, src, map[string]string{"f": "x", "plain": "y"})
	needXattrs(t, src)
	f := filepath.Join(src, "f")
	must(t, unix.Setxattr(f, "user.b", []byte("2"), 0))
	must(t, unix.Setxattr(f, "user.a", bytes.Repeat([]byte{0, 1, 2}, 1000), 0)) // > first buffer
	must(t, os.Symlink("f", filepath.Join(src, "link")))
	acl := false
	if _, err := exec.LookPath("setfacl"); err == nil {
		acl = exec.Command("setfacl", "-m", "u:0:r", f).Run() == nil //nolint:gosec // test
	}
	r := newRepo(t)
	res, err := backup.Run(context.Background(), r, opts(r, src))
	must(t, err)
	if len(res.Errors)+len(res.Warnings) != 0 {
		t.Fatalf("errors %v warnings %v", res.Errors, res.Warnings)
	}
	got := listSnapshot(t, r, res.Snapshot)
	x := got[f].Xattrs
	names := map[string][]byte{}
	for _, a := range x {
		names[string(a.Name)] = a.Value
	}
	if string(names["user.b"]) != "2" || len(names["user.a"]) != 3000 {
		t.Fatalf("xattrs: %v", names)
	}
	if acl && len(names["system.posix_acl_access"]) == 0 {
		t.Errorf("ACL not recorded: %v", names)
	}
	for _, a := range got[filepath.Join(src, "link")].Xattrs {
		if bytes.HasPrefix(a.Name, []byte("user.")) {
			t.Errorf("symlink followed for xattrs: %s", a.Name)
		}
	}
	for i := 1; i < len(x); i++ {
		if bytes.Compare(x[i-1].Name, x[i].Name) >= 0 {
			t.Error("xattrs not sorted")
		}
	}
}

// T-156 → S-1.4: owner names recorded next to uid/gid (ADR-0007 M-2).
func TestOwnerNames(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	writeFiles(t, src, map[string]string{"f": "x"})
	u, err := user.LookupId(strconv.Itoa(os.Getuid()))
	if err != nil {
		t.Skipf("no passwd entry for uid %d", os.Getuid())
	}
	r := newRepo(t)
	res, err := backup.Run(context.Background(), r, opts(r, src))
	must(t, err)
	e := listSnapshot(t, r, res.Snapshot)[filepath.Join(src, "f")]
	if e.User != u.Username || int(e.UID) != os.Getuid() {
		t.Errorf("owner %d %q, want %s %q", e.UID, e.User, u.Uid, u.Username)
	}
	if g, err := user.LookupGroupId(strconv.Itoa(os.Getgid())); err == nil && e.Group != g.Name {
		t.Errorf("group %q, want %q", e.Group, g.Name)
	}
}

// T-157 → S-1.6: hardlinks: one head with content, members with the same
// link ID and no content; IDs stable when another link group is added
// (ADR-0007 M-3).
func TestHardlinks(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	writeFiles(t, src, map[string]string{"a/one": "shared content", "z/solo": "s"})
	must(t, os.Link(filepath.Join(src, "a/one"), filepath.Join(src, "a/two")))
	must(t, os.Link(filepath.Join(src, "a/one"), filepath.Join(src, "z/three")))
	r := newRepo(t)
	res, err := backup.Run(context.Background(), r, opts(r, src))
	must(t, err)
	got := listSnapshot(t, r, res.Snapshot)
	head, m1, m2 := got[filepath.Join(src, "a/one")], got[filepath.Join(src, "a/two")], got[filepath.Join(src, "z/three")]
	if !head.LinkHead || head.LinkID == 0 || len(head.Chunks) != 1 {
		t.Fatalf("head: %+v", head)
	}
	for _, m := range []format.Entry{m1, m2} {
		if m.LinkHead || m.LinkID != head.LinkID || len(m.Chunks) != 0 || m.Size != head.Size {
			t.Errorf("member %s: %+v", m.Name, m)
		}
	}
	if s := got[filepath.Join(src, "z/solo")]; s.LinkID != 0 {
		t.Errorf("solo file has link ID %d", s.LinkID)
	}
	// A new link group earlier in walk order keeps the old group's ID.
	writeFiles(t, src, map[string]string{"0/x": "other"})
	must(t, os.Link(filepath.Join(src, "0/x"), filepath.Join(src, "0/y")))
	res2, err := backup.Run(context.Background(), r, opts(r, src))
	must(t, err)
	got2 := listSnapshot(t, r, res2.Snapshot)
	if got2[filepath.Join(src, "a/one")].LinkID != head.LinkID {
		t.Error("link ID changed when another group was added")
	}
	if subtree(t, r, res.Snapshot, filepath.Join(src, "z")) != subtree(t, r, res2.Snapshot, filepath.Join(src, "z")) {
		t.Error("unchanged dir z got a new tree")
	}
}

// T-158 → S-1.8: holes recorded, not stored; data regions chunked alone
// (ADR-0007 M-4).
func TestSparse(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	must(t, os.MkdirAll(src, 0o755))
	p := filepath.Join(src, "sparse")
	fd, err := os.Create(p)
	must(t, err)
	data := randData(64<<10, 7)
	_, err = fd.WriteAt(data, 4<<20) // hole 0..4 MiB, data, hole to 16 MiB
	must(t, err)
	must(t, fd.Truncate(16<<20))
	must(t, fd.Close())
	allHole := filepath.Join(src, "allhole")
	must(t, os.WriteFile(allHole, nil, 0o644))
	must(t, os.Truncate(allHole, 1<<20))
	var st unix.Stat_t
	must(t, unix.Stat(p, &st))
	if st.Blocks*512 >= st.Size {
		t.Skip("file system does not create holes")
	}
	r := newRepo(t)
	res, err := backup.Run(context.Background(), r, opts(r, src))
	must(t, err)
	if len(res.Errors) != 0 {
		t.Fatal(res.Errors)
	}
	got := listSnapshot(t, r, res.Snapshot)
	e := got[p]
	if e.Size != 16<<20 || len(e.Holes) != 2 || e.FileKey.Len != uint64(len(data)) {
		t.Fatalf("sparse entry: size %d holes %v key len %d", e.Size, e.Holes, e.FileKey.Len)
	}
	if e.Holes[0].Off != 0 || e.Holes[1].Off+e.Holes[1].Len != 16<<20 {
		t.Errorf("holes %v", e.Holes)
	}
	a := got[allHole]
	if a.Size != 1<<20 || len(a.Chunks) != 0 || len(a.Holes) != 1 {
		t.Errorf("all-hole entry: %+v", a)
	}
	if res.Stats.Bytes >= 1<<20 {
		t.Errorf("read %d bytes: holes were read as data", res.Stats.Bytes)
	}
}

// S-1.5: a file system without xattr support yields none and no warning.
func TestNoXattrSupportIsQuiet(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	writeFiles(t, src, map[string]string{"f": "x"})
	if err := unix.Setxattr(filepath.Join(src, "f"), "user.p", []byte("1"), 0); !errors.Is(err, unix.ENOTSUP) {
		t.Skip("file system supports xattrs")
	}
	r := newRepo(t)
	res, err := backup.Run(context.Background(), r, opts(r, src))
	must(t, err)
	if len(res.Warnings) != 0 {
		t.Errorf("warnings: %v", res.Warnings)
	}
}
