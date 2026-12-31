// SPDX-License-Identifier: MIT

package backup

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/format"
)

// dirNode collects the entries of one directory until every child is done,
// then writes the tree. pending counts the walker's own hold plus one per
// file and subdirectory still in flight; whoever drops it to zero finishes
// the directory.
type dirNode struct {
	e       *engine
	parent  *dirNode
	self    *item // this dir's entry in the parent
	path    string
	items   []*item // appended by the walker only; items are stable pointers
	pending atomic.Int64
}

// item is one entry; readers, workers and child dirs write through the
// pointer, never through the slice.
type item struct {
	ent    format.Entry
	failed bool
}

func (e *engine) newDir(parent *dirNode, self *item, path string) *dirNode {
	d := &dirNode{e: e, parent: parent, self: self, path: path}
	d.pending.Store(1)
	return d
}

// add appends an entry. Only the walker calls add, and only before
// releasing its hold, so no child can finish the dir early.
func (d *dirNode) add(ent format.Entry) *item {
	it := &item{ent: ent}
	d.items = append(d.items, it)
	return it
}

func (d *dirNode) hold() { d.pending.Add(1) }

func (d *dirNode) done() {
	if d.pending.Add(-1) == 0 {
		d.finish()
	}
}

func (d *dirNode) finish() {
	e := d.e
	t := format.NewTree()
	for _, it := range d.items {
		if !it.failed {
			t.Entries = append(t.Entries, it.ent)
		}
	}
	id, err := e.putMeta(format.Marshal(t))
	if err != nil {
		e.fail(fmt.Errorf("backup: tree %s: %w", d.path, err))
		return
	}
	e.addRef(id)
	if d.parent == nil {
		e.rootID = id // read after all goroutines have stopped
		return
	}
	d.self.ent.Subtree = id
	d.parent.done()
}

// walkRoots builds the root tree: intermediate directories down to each start
// point carry their own metadata but only the start points below them.
func (e *engine) walkRoots() {
	root := e.newDir(nil, nil, "/")
	if slices.Contains(e.o.Paths, "/") {
		e.walkDir(root, "/")
	} else {
		e.walkVirtual(root, "/", e.o.Paths)
	}
	root.done()
}

// walkVirtual adds to d (directory dir) the children leading to start points
// under dir.
func (e *engine) walkVirtual(d *dirNode, dir string, starts []string) {
	groups := map[string][]string{}
	var names []string
	for _, p := range starts {
		rest := strings.TrimPrefix(p, strings.TrimSuffix(dir, "/")+"/")
		name, _, _ := strings.Cut(rest, "/")
		if _, ok := groups[name]; !ok {
			names = append(names, name)
		}
		groups[name] = append(groups[name], p)
	}
	slices.Sort(names)
	for _, name := range names {
		path := filepath.Join(dir, name)
		if slices.Contains(groups[name], path) {
			e.walkEntry(d, path, name) // start point: everything below
			continue
		}
		ent, _, err := e.entryFor(path, name)
		if err != nil {
			e.entryError(path, err)
			continue
		}
		if ent.Type != format.TypeDir {
			e.entryError(path, fmt.Errorf("not a directory (%v)", ent.Type))
			continue
		}
		e.stats.dirs.Add(1)
		it := d.add(ent)
		d.hold()
		sub := e.newDir(d, it, path)
		e.walkVirtual(sub, path, groups[name])
		sub.done()
	}
}

// walkDir adds every entry of directory dir to d.
func (e *engine) walkDir(d *dirNode, dir string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		e.entryError(dir, err) // the dir itself is kept, with what was listed
	}
	for _, de := range ents { // sorted by name: bytewise, as trees require
		if e.ctx.Err() != nil {
			return
		}
		e.walkEntry(d, filepath.Join(dir, de.Name()), de.Name())
	}
}

// walkEntry adds one entry (and, for a directory, its whole subtree) to d.
func (e *engine) walkEntry(d *dirNode, path, name string) {
	if e.ctx.Err() != nil {
		return
	}
	ent, st, err := e.entryFor(path, name)
	if err != nil {
		e.entryError(path, err)
		return
	}
	switch ent.Type {
	case format.TypeDir:
		e.stats.dirs.Add(1)
		it := d.add(ent)
		d.hold()
		sub := e.newDir(d, it, path)
		e.walkDir(sub, path)
		sub.done()
	case format.TypeFile:
		e.stats.files.Add(1)
		it := d.add(ent)
		d.hold()
		select {
		case e.files <- &fileTask{dir: d, it: it, path: path, size: st.Size}:
		case <-e.ctx.Done():
			it.failed = true
			d.done()
		}
	default:
		d.add(ent)
	}
}

// entryFor lstats path and fills the core metadata (S-1.4, S-1.7, S-1.9).
func (e *engine) entryFor(path, name string) (format.Entry, *syscall.Stat_t, error) {
	var st syscall.Stat_t
	if err := syscall.Lstat(path, &st); err != nil {
		return format.Entry{}, nil, err
	}
	ent := format.Entry{
		Name:    []byte(name),
		Mode:    st.Mode & 0o7777,
		UID:     st.Uid,
		GID:     st.Gid,
		MtimeNs: st.Mtim.Nano(),
		CtimeNs: st.Ctim.Nano(),
	}
	if e.o.Atime {
		ent.AtimeNs = st.Atim.Nano()
	}
	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFREG:
		ent.Type = format.TypeFile
	case syscall.S_IFDIR:
		ent.Type = format.TypeDir
		ent.Subtree = crypt.BlockID{0xff} // placeholder until the subtree is written
	case syscall.S_IFLNK:
		ent.Type = format.TypeSymlink
		t, err := os.Readlink(path)
		if err != nil {
			return format.Entry{}, nil, err
		}
		ent.Target = []byte(t)
	case syscall.S_IFCHR:
		ent.Type, ent.Rdev = format.TypeChar, st.Rdev
	case syscall.S_IFBLK:
		ent.Type, ent.Rdev = format.TypeBlock, st.Rdev
	case syscall.S_IFIFO:
		ent.Type = format.TypeFIFO
	case syscall.S_IFSOCK:
		ent.Type = format.TypeSocket
	default:
		return format.Entry{}, nil, fmt.Errorf("unknown file type %o", st.Mode&syscall.S_IFMT)
	}
	return ent, &st, nil
}
