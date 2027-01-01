// SPDX-License-Identifier: MIT

package restore

import (
	"context"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/maarten-boot/amrta/internal/classify"
	"github.com/maarten-boot/amrta/internal/format"
)

// T-171 → S-9.4: owners by name when it exists here, else the number;
// --numeric-owner uses numbers (ADR-0007 R-1).
func TestOwners(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	uid, _ := strconv.Atoi(me.Uid)
	o := newOwners(false)
	e := &format.Entry{UID: 54321, GID: 54321, User: me.Username, Group: "no-such-group-amrta"}
	if u, g := o.ids(e); u != uid || g != 54321 {
		t.Errorf("by name: %d %d", u, g)
	}
	if u, _ := o.ids(&format.Entry{UID: 7, User: "no-such-user-amrta"}); u != 7 {
		t.Errorf("unknown name: %d", u)
	}
	if u, g := newOwners(true).ids(e); u != 54321 || g != 54321 {
		t.Errorf("numeric: %d %d", u, g)
	}
	if o.users[me.Username] != uid || o.groups["no-such-group-amrta"] != -1 {
		t.Errorf("cache: %v %v", o.users, o.groups)
	}
}

// T-171: as root (faked), owners are set; failures become one grouped
// warning; devices that cannot be made are entry errors.
func TestFakeRootOwnerAndDevices(t *testing.T) {
	old := geteuid
	geteuid = func() int { return 0 }
	defer func() { geteuid = old }()
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	m := mem{}
	file := func(name string, uid uint32, u string) format.Entry {
		return format.Entry{Name: []byte(name), Type: format.TypeFile, Mode: 0o600, UID: uid, GID: uint32(os.Getgid()), User: u, Class: classify.Default} //nolint:gosec // test gid
	}
	snap := m.snapshot(t, []format.Entry{
		file("mine", 54321, me.Username), // name maps to me: chown allowed
		file("other1", 54321, ""),        // foreign uid: EPERM unless really root
		file("other2", 54322, ""),
		{Name: []byte("dev"), Type: format.TypeChar, Mode: 0o600, Rdev: 0x0103},
	})
	dst := t.TempDir()
	res, err := Restore(context.Background(), m, snap, dst, Options{Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	if os.Getuid() == 0 {
		t.Skip("really root: chown and mknod succeed")
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0].Error(), "owner") || !strings.Contains(res.Warnings[0].Error(), "2 entries") {
		t.Errorf("warnings: %v", res.Warnings)
	}
	if len(res.Errors) != 1 || !strings.Contains(res.Errors[0].Error(), "mknod") {
		t.Errorf("errors: %v", res.Errors)
	}
	if _, err := os.Stat(filepath.Join(dst, "mine")); err != nil {
		t.Error(err)
	}
}

func TestFailuresSummary(t *testing.T) {
	f := newFailures()
	f.add("xattr security.selinux", "operation not permitted", "/a")
	f.add("xattr security.selinux", "operation not permitted", "/b")
	f.add("owner", "operation not permitted", "/c")
	s := f.summary()
	if len(s) != 2 || s[0].Path != "/a" || !strings.Contains(s[0].Error(), "(2 entries") || strings.Contains(s[1].Error(), "entries") {
		t.Errorf("summary: %v", s)
	}
}
