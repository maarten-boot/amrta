// SPDX-License-Identifier: MIT

package backup

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/format"
	"github.com/maarten-boot/amrta/internal/match"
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
	dev     uint64    // file system of the start point below which d lies (W-3)
	rules   match.Set // .amrtaignore patterns in force for d's children (W-2)

	ptree       *format.Tree // parent snapshot's copy of d (K-1), walker only
	ptreeLoaded bool
}

// item is one entry; readers, workers and child dirs write through the
// pointer, never through the slice.
type item struct {
	ent    format.Entry
	failed bool
}

func (e *engine) newDir(parent *dirNode, self *item, path string) *dirNode {
	d := &dirNode{e: e, parent: parent, self: self, path: path}
	if parent != nil {
		d.dev, d.rules = parent.dev, parent.rules
	}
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
	if slices.Contains(e.top, "/") {
		root.dev = rootDev()
		e.walkDir(root, "/")
	} else {
		e.walkVirtual(root, "/", e.top)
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
			e.walkEntry(d, path, name, true) // start point: everything below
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
		e.virtualDir(d, ent, path, groups[name])
	}
}

// virtualDir adds directory path with its own metadata but, below it, only
// the paths leading to start points.
func (e *engine) virtualDir(d *dirNode, ent format.Entry, path string, starts []string) {
	e.stats.dirs.Add(1)
	it := d.add(ent)
	d.hold()
	sub := e.newDir(d, it, path)
	e.walkVirtual(sub, path, starts)
	sub.done()
}

// isStart reports whether path is one of the start points.
func (e *engine) isStart(path string) bool {
	_, ok := slices.BinarySearch(e.o.Paths, path)
	return ok
}

// startsBelow returns the start points strictly inside dir.
func (e *engine) startsBelow(dir string) []string {
	var out []string
	for _, p := range e.o.Paths {
		if p != dir && within(p, dir) {
			out = append(out, p)
		}
	}
	return out
}

func rootDev() uint64 {
	var st syscall.Stat_t
	if syscall.Stat("/", &st) != nil {
		return 0
	}
	return st.Dev
}

// walkDir adds every entry of directory dir to d.
func (e *engine) walkDir(d *dirNode, dir string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		e.entryError(dir, err) // the dir itself is kept, with what was listed
	}
	if e.o.ExcludeCaches && hasCacheTag(dir) {
		ents = slices.DeleteFunc(ents, func(de os.DirEntry) bool { return de.Name() != cacheTagName })
	}
	if e.o.IgnoreFile != "" && slices.ContainsFunc(ents, func(de os.DirEntry) bool { return de.Name() == e.o.IgnoreFile }) {
		e.readIgnoreFile(d, dir)
	}
	for _, de := range ents { // sorted by name: bytewise, as trees require
		if e.ctx.Err() != nil {
			return
		}
		e.walkEntry(d, filepath.Join(dir, de.Name()), de.Name(), false)
	}
}

// readIgnoreFile adds the patterns of dir's ignore file to d's rules. A bad
// file is reported and ignored; the backup goes on.
func (e *engine) readIgnoreFile(d *dirNode, dir string) {
	name := filepath.Join(dir, e.o.IgnoreFile)
	f, err := openNoATime(name)
	if err != nil {
		e.entryError(name, err)
		return
	}
	defer func() { _ = f.Close() }()
	s, err := match.ReadFrom(io.LimitReader(f, maxIgnoreFile), dir, name)
	if err != nil {
		e.entryError(name, err)
		return
	}
	d.rules = append(slices.Clip(d.rules), s...) // never write into the parent's backing array
}

const maxIgnoreFile = 1 << 20

// excluded reports whether a walked (not start point) entry is left out
// entirely (W-1 repo and cache dirs, W-2 patterns).
func (e *engine) excluded(d *dirNode, path string, isDir bool) bool {
	return slices.Contains(e.o.SkipPaths, path) || e.o.Excludes.Match(path, isDir) || d.rules.Match(path, isDir)
}

// descend reports whether the walker goes into directory path: not for the
// virtual file systems (W-1) or another file system (W-3), unless path is a
// start point.
func (e *engine) descend(d *dirNode, path string, st *syscall.Stat_t, start bool) bool {
	if start {
		return true
	}
	if slices.Contains(defaultSkips, path) {
		return false
	}
	return e.o.CrossFS || st.Dev == d.dev
}

// defaultSkips are recorded as empty dirs when reached (S-1.2, ADR-0007 W-1).
// A variable so tests can point it at a test tree.
var defaultSkips = []string{"/proc", "/sys", "/dev", "/run", "/tmp"}

const (
	cacheTagName = "CACHEDIR.TAG"
	cacheTagSig  = "Signature: 8a477f597d28d172789f06886806bc55"
)

// hasCacheTag reports whether dir holds a valid CACHEDIR.TAG (bford.info/cachedir).
func hasCacheTag(dir string) bool {
	f, err := openNoATime(filepath.Join(dir, cacheTagName))
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	b := make([]byte, len(cacheTagSig))
	_, err = io.ReadFull(f, b)
	return err == nil && string(b) == cacheTagSig
}

// walkEntry adds one entry (and, for a directory, its whole subtree) to d.
// start marks a start point: never excluded, always descended.
func (e *engine) walkEntry(d *dirNode, path, name string, start bool) {
	if e.ctx.Err() != nil {
		return
	}
	ent, st, err := e.entryFor(path, name)
	if err != nil {
		e.entryError(path, err)
		return
	}
	start = start || e.isStart(path)
	if !start && e.excluded(d, path, ent.Type == format.TypeDir) {
		if below := e.startsBelow(path); len(below) > 0 && ent.Type == format.TypeDir {
			e.virtualDir(d, ent, path, below)
		}
		return
	}
	switch ent.Type {
	case format.TypeDir:
		e.stats.dirs.Add(1)
		it := d.add(ent)
		d.hold()
		sub := e.newDir(d, it, path)
		if start {
			sub.dev = st.Dev
		}
		switch {
		case e.descend(d, path, st, start):
			e.walkDir(sub, path)
			sub.ptree = nil // children are walked: free the parent's copy
		default: // recorded as an empty dir, except for the way to start points inside
			if below := e.startsBelow(path); len(below) > 0 {
				e.walkVirtual(sub, path, below)
			}
		}
		sub.done()
	case format.TypeFile:
		e.stats.files.Add(1)
		if st.Nlink > 1 {
			id, head := e.links.lookup(st.Dev, st.Ino, path)
			ent.LinkID, ent.LinkHead = id, head
			if !head { // content lives with the head (ADR-0007 M-3)
				ent.Size = uint64(st.Size) //nolint:gosec // lstat size of a regular file is ≥ 0
				d.add(ent)
				return
			}
		}
		it := d.add(ent)
		d.hold()
		if c := e.known(d, path, name, st); c != nil {
			select {
			case e.hits <- &hitTask{dir: d, it: it, path: path, st: st, c: *c}:
			case <-e.ctx.Done():
				it.failed = true
				d.done()
			}
			return
		}
		e.read(d, it, path, st)
	default:
		d.add(ent)
	}
}

// read queues a file for the readers; d already holds it.
func (e *engine) read(d *dirNode, it *item, path string, st *syscall.Stat_t) {
	select {
	case e.files <- &fileTask{dir: d, it: it, path: path, size: st.Size, blocks: st.Blocks}:
	case <-e.ctx.Done():
		it.failed = true
		d.done()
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
		User:    e.names.user(st.Uid),
		Group:   e.names.group(st.Gid),
		MtimeNs: st.Mtim.Nano(),
		CtimeNs: st.Ctim.Nano(),
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFSOCK {
		x, err := readXattrs(path)
		if err != nil {
			e.entryWarning(path, err) // kept with what could be read
		}
		ent.Xattrs = x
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
