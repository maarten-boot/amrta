// SPDX-License-Identifier: MIT

package backup

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os/user"
	"slices"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/maarten-boot/amrta/internal/format"
)

// Limits against hostile or broken file systems.
const (
	maxXattrList  = 1 << 20 // bytes of names
	maxXattrValue = 1 << 20 // bytes per value (kernel max is 64 KiB)
)

// readXattrs returns the extended attributes of path, without following a
// symlink, sorted by name (ADR-0007 M-1). POSIX ACLs and SELinux labels are
// xattrs too (system.posix_acl_*, security.selinux) and stored raw. A file
// system without xattr support gives none and no error.
func readXattrs(path string) ([]format.Xattr, error) {
	names, err := listXattrs(path)
	if err != nil || len(names) == 0 {
		return nil, err
	}
	out := make([]format.Xattr, 0, len(names))
	var firstErr error
	for _, n := range names {
		v, err := getXattr(path, n)
		if errors.Is(err, unix.ENODATA) {
			continue // removed meanwhile
		}
		if err != nil {
			if firstErr == nil {
				firstErr = &xattrError{name: n, err: err}
			}
			continue
		}
		out = append(out, format.Xattr{Name: []byte(n), Value: v})
	}
	slices.SortFunc(out, func(a, b format.Xattr) int { return bytes.Compare(a.Name, b.Name) })
	return out, firstErr
}

type xattrError struct {
	name string
	err  error
}

func (e *xattrError) Error() string { return "xattr " + e.name + ": " + e.err.Error() }
func (e *xattrError) Unwrap() error { return e.err }

func unsupported(err error) bool {
	return errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP)
}

func listXattrs(path string) ([]string, error) {
	buf := make([]byte, 256)
	for {
		n, err := unix.Llistxattr(path, buf)
		switch {
		case unsupported(err):
			return nil, nil
		case errors.Is(err, unix.ERANGE):
			n, err = unix.Llistxattr(path, nil)
			if err != nil {
				return nil, err
			}
			if n > maxXattrList {
				return nil, errors.New("xattr list too large")
			}
			buf = make([]byte, n+64)
			continue
		case err != nil:
			return nil, err
		}
		var names []string
		for name := range bytes.SplitSeq(buf[:n], []byte{0}) {
			if len(name) > 0 {
				names = append(names, string(name))
			}
		}
		return names, nil
	}
}

func getXattr(path, name string) ([]byte, error) {
	buf := make([]byte, 256)
	for {
		n, err := unix.Lgetxattr(path, name, buf)
		if errors.Is(err, unix.ERANGE) {
			n, err = unix.Lgetxattr(path, name, nil)
			if err != nil {
				return nil, err
			}
			if n > maxXattrValue {
				return nil, errors.New("value too large")
			}
			buf = make([]byte, n+64)
			continue
		}
		if err != nil {
			return nil, err
		}
		return bytes.Clone(buf[:n]), nil
	}
}

// names caches uid/gid → name lookups for one run (ADR-0007 M-2). Only the
// walker goroutine uses it.
type names struct{ users, groups map[uint32]string }

func newNames() *names {
	return &names{users: map[uint32]string{}, groups: map[uint32]string{}}
}

func (n *names) user(uid uint32) string {
	if s, ok := n.users[uid]; ok {
		return s
	}
	var s string
	if u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10)); err == nil {
		s = u.Username
	}
	n.users[uid] = s
	return s
}

func (n *names) group(gid uint32) string {
	if s, ok := n.groups[gid]; ok {
		return s
	}
	var s string
	if g, err := user.LookupGroupId(strconv.FormatUint(uint64(gid), 10)); err == nil {
		s = g.Name
	}
	n.groups[gid] = s
	return s
}

// links tracks regular files with several hard links within one run (ADR-0007 M-3). Only
// the walker goroutine uses it.
type links struct {
	byInode map[[2]uint64]uint64 // (dev, ino) → link ID
	used    map[uint64]struct{}
}

func newLinks() *links {
	return &links{byInode: map[[2]uint64]uint64{}, used: map[uint64]struct{}{}}
}

// lookup returns the link ID of (dev, ino) and whether path is the head
// (first seen). The ID is derived from the head's path, so adding a
// hardlink elsewhere does not renumber other groups and change their trees.
func (l *links) lookup(dev, ino uint64, path string) (id uint64, head bool) {
	k := [2]uint64{dev, ino}
	if id, ok := l.byInode[k]; ok {
		return id, false
	}
	sum := sha256.Sum256([]byte(path))
	id = binary.BigEndian.Uint64(sum[:8])
	for _, taken := l.used[id]; id == 0 || taken; _, taken = l.used[id] {
		id++ // collision within this snapshot: deterministic next free ID
	}
	l.used[id] = struct{}{}
	l.byInode[k] = id
	return id, true
}
