// SPDX-License-Identifier: MIT

// Package browse reads snapshot trees without restoring: find entries by
// pattern and diff two snapshots (S-9.6, ADR-0007 R-5).
package browse

import (
	"bytes"
	"path"
	"slices"

	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/format"
	"github.com/maarten-boot/amrta/internal/match"
	"github.com/maarten-boot/amrta/internal/restore"
)

// Find calls fn for every entry below root whose snapshot path matches
// pats, in tree order. Subtrees no pattern can match are not loaded. An
// error from fn or an unreadable tree stops the walk.
func Find(src restore.Source, k *crypt.Keys, root crypt.BlockID, pats match.Set, fn func(p string, e *format.Entry) error) error {
	return find(src, k, root, "/", pats, fn)
}

func find(src restore.Source, k *crypt.Keys, id crypt.BlockID, dir string, pats match.Set, fn func(string, *format.Entry) error) error {
	t, err := restore.LoadTree(src, k, id)
	if err != nil {
		return err
	}
	for i := range t.Entries {
		e := &t.Entries[i]
		p := path.Join(dir, string(e.Name))
		isDir := e.Type == format.TypeDir
		if pats.Match(p, isDir) {
			if err := fn(p, e); err != nil {
				return err
			}
		}
		if isDir && pats.MayMatchBelow(p) {
			if err := find(src, k, e.Subtree, p, pats, fn); err != nil {
				return err
			}
		}
	}
	return nil
}

// Op is the kind of a change.
type Op byte

// Diff change kinds.
const (
	Added    Op = '+'
	Removed  Op = '-'
	Modified Op = 'M' // content (or type) differs
	Meta     Op = 'm' // only metadata differs
)

// Change is one difference between two snapshots. Old is nil for Added,
// New for Removed.
type Change struct {
	Op       Op
	Path     string
	Old, New *format.Entry
}

// Diff calls fn for every difference between trees a and b, in path order.
// Equal subtree IDs are skipped without loading (tree dedup makes this
// cheap). A type change is reported as Removed + Added; everything below
// an added or removed dir is reported too.
func Diff(src restore.Source, k *crypt.Keys, a, b crypt.BlockID, fn func(Change) error) error {
	d := differ{src: src, k: k, fn: fn}
	return d.trees(a, b, "/")
}

type differ struct {
	src restore.Source
	k   *crypt.Keys
	fn  func(Change) error
}

func (d *differ) load(id crypt.BlockID) ([]format.Entry, error) {
	if id == (crypt.BlockID{}) {
		return nil, nil
	}
	t, err := restore.LoadTree(d.src, d.k, id)
	if err != nil {
		return nil, err
	}
	return t.Entries, nil
}

func (d *differ) trees(a, b crypt.BlockID, dir string) error {
	if a == b {
		return nil
	}
	ea, err := d.load(a)
	if err != nil {
		return err
	}
	eb, err := d.load(b)
	if err != nil {
		return err
	}
	i, j := 0, 0
	for i < len(ea) || j < len(eb) {
		var c int
		switch {
		case i == len(ea):
			c = 1
		case j == len(eb):
			c = -1
		default:
			c = bytes.Compare(ea[i].Name, eb[j].Name)
		}
		switch {
		case c < 0:
			if err := d.side(Removed, &ea[i], dir); err != nil {
				return err
			}
			i++
		case c > 0:
			if err := d.side(Added, &eb[j], dir); err != nil {
				return err
			}
			j++
		default:
			if err := d.pair(&ea[i], &eb[j], dir); err != nil {
				return err
			}
			i++
			j++
		}
	}
	return nil
}

// side reports an entry present on one side only, with its subtree.
func (d *differ) side(op Op, e *format.Entry, dir string) error {
	p := path.Join(dir, string(e.Name))
	c := Change{Op: op, Path: p}
	if op == Added {
		c.New = e
	} else {
		c.Old = e
	}
	if err := d.fn(c); err != nil {
		return err
	}
	if e.Type != format.TypeDir {
		return nil
	}
	if op == Added {
		return d.trees(crypt.BlockID{}, e.Subtree, p)
	}
	return d.trees(e.Subtree, crypt.BlockID{}, p)
}

func (d *differ) pair(a, b *format.Entry, dir string) error {
	if a.Type != b.Type {
		if err := d.side(Removed, a, dir); err != nil {
			return err
		}
		return d.side(Added, b, dir)
	}
	p := path.Join(dir, string(a.Name))
	switch {
	case a.Type == format.TypeFile && !sameContent(a, b):
		if err := d.fn(Change{Op: Modified, Path: p, Old: a, New: b}); err != nil {
			return err
		}
	case !sameMeta(a, b):
		if err := d.fn(Change{Op: Meta, Path: p, Old: a, New: b}); err != nil {
			return err
		}
	}
	if a.Type == format.TypeDir {
		return d.trees(a.Subtree, b.Subtree, p)
	}
	return nil
}

// sameContent compares file content identity. A hardlink member has no
// content of its own; its head is compared where it is.
func sameContent(a, b *format.Entry) bool {
	return a.Size == b.Size && a.FileKey == b.FileKey && slices.Equal(a.Holes, b.Holes)
}

// sameMeta compares what restore sets, ignoring ctime and atime (they
// change without the entry changing for the user).
func sameMeta(a, b *format.Entry) bool {
	return a.Mode == b.Mode && a.UID == b.UID && a.GID == b.GID && a.User == b.User && a.Group == b.Group &&
		a.MtimeNs == b.MtimeNs && bytes.Equal(a.Target, b.Target) && a.Rdev == b.Rdev &&
		slices.EqualFunc(a.Xattrs, b.Xattrs, func(x, y format.Xattr) bool {
			return bytes.Equal(x.Name, y.Name) && bytes.Equal(x.Value, y.Value)
		})
}
