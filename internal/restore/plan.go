// SPDX-License-Identifier: MIT

package restore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/format"
)

type runner struct {
	ctx    context.Context
	src    Source
	o      Options
	write  bool   // change the target
	fetch  bool   // read chunk data (not in a dry run)
	target string // "" for Verify
	root   bool   // may set owners and create devices
	res    Result
	rootID crypt.BlockID

	pipe  *pipeline
	mu    sync.Mutex // res.Errors
	bytes atomic.Uint64

	links  map[uint64]*linkState
	heads  map[uint64]*format.Entry // all link heads of the snapshot, loaded on demand
	owners *owners
	fails  *failures
}

// linkState is one hardlink group met during the walk.
type linkState struct {
	path string        // where its content was restored; "" = not yet
	head *format.Entry // the entry carrying the content
}

// pdir is a directory being restored. One on the way to selected entries
// is created only when something below it is (partial restore, S-9.2).
// pending counts the planner's hold plus one per file and subdir in flight;
// whoever drops it to zero applies the dir's metadata, after all children.
type pdir struct {
	r       *runner
	parent  *pdir
	path    string // target path
	snap    string // snapshot path
	ent     *format.Entry
	created bool
	keep    bool // existed and the policy keeps it: no metadata
	pending atomic.Int64
}

func (r *runner) newDir(parent *pdir, p, sp string, e *format.Entry) *pdir {
	d := &pdir{r: r, parent: parent, path: p, snap: sp, ent: e}
	d.pending.Store(1)
	if parent != nil {
		parent.hold()
	}
	return d
}

func (d *pdir) hold() { d.pending.Add(1) }

func (d *pdir) done() {
	if d.pending.Add(-1) != 0 {
		return
	}
	if d.ent != nil && d.created && !d.keep {
		if err := d.r.meta(d.ent, d.path, d.snap); err != nil { // children changed its mtime
			d.r.fail(d.snap, err)
		}
	}
	if d.parent != nil {
		d.parent.done()
	}
}

func (r *runner) addBytes(n uint64) { r.bytes.Add(n) }

// geteuid is replaced in tests.
var geteuid = os.Geteuid

// Restore writes snapshot snap below target (created if missing). Entries
// that fail are listed in Result.Errors; the error return is for failures
// that stop the whole restore (snapshot or root unreadable, cancellation).
func Restore(ctx context.Context, src Source, snap crypt.BlockID, target string, o Options) (*Result, error) {
	if !o.DryRun {
		if err := os.MkdirAll(target, 0o700); err != nil {
			return nil, fmt.Errorf("restore: %w", err)
		}
	}
	r := &runner{ctx: ctx, src: src, o: o, write: !o.DryRun, fetch: !o.DryRun, target: target}
	r.root = r.write && geteuid() == 0
	return r.run(snap)
}

// Verify reads and checks every block of snapshot snap without writing
// (check --read-data, S-10.2).
func Verify(ctx context.Context, src Source, snap crypt.BlockID, o Options) (*Result, error) {
	o.Include, o.Exclude = nil, nil
	r := &runner{ctx: ctx, src: src, o: o, fetch: true}
	return r.run(snap)
}

func (r *runner) run(snap crypt.BlockID) (*Result, error) {
	if r.o.Keys == nil {
		return nil, errors.New("restore: keys required")
	}
	s, err := LoadSnapshot(r.src, r.o.Keys, snap)
	if err != nil {
		return nil, fmt.Errorf("restore: snapshot %s: %w", snap, err)
	}
	r.rootID = s.Root
	r.links = map[uint64]*linkState{}
	r.owners = newOwners(r.o.NumericOwner)
	r.fails = newFailures()
	if r.fetch {
		r.pipe = newPipeline(r)
	}
	root := r.newDir(nil, r.target, "/", nil)
	root.created = true
	err = r.walk(s.Root, root, false)
	root.done()
	if r.pipe != nil {
		r.pipe.close() // every file finished, every dir's metadata applied
	}
	if err != nil {
		return nil, err
	}
	if err := r.ctx.Err(); err != nil {
		return nil, err
	}
	r.res.Bytes = r.bytes.Load()
	r.res.Warnings = append(r.res.Warnings, r.fails.summary()...)
	return &r.res, nil
}

func (r *runner) fail(p string, err error) {
	r.mu.Lock()
	r.res.Errors = append(r.res.Errors, EntryError{Path: p, Err: err})
	r.mu.Unlock()
}

func (r *runner) act(op Op, sp string, e *format.Entry) {
	if r.o.OnAction != nil && r.target != "" {
		r.o.OnAction(Action{Op: op, Path: sp, Type: e.Type, Size: e.Size})
	}
}

// walk restores (or verifies) the tree id into pd. sel means an ancestor
// was selected, so everything below is.
func (r *runner) walk(id crypt.BlockID, pd *pdir, sel bool) error {
	if err := r.ctx.Err(); err != nil {
		return err
	}
	t, err := LoadTree(r.src, r.o.Keys, id)
	if err != nil {
		if pd.snap == "/" {
			return fmt.Errorf("restore: root tree: %w", err)
		}
		r.fail(pd.snap, err)
		return nil
	}
	all := len(r.o.Include) == 0
	for i := range t.Entries {
		e := &t.Entries[i]
		sp := path.Join(pd.snap, string(e.Name)) // names are validated: no '/', '.', '..'
		p := filepath.Join(pd.path, string(e.Name))
		isDir := e.Type == format.TypeDir
		if r.o.Exclude.Match(sp, isDir) {
			continue
		}
		if !sel && !all && !r.o.Include.Match(sp, isDir) {
			if e.LinkHead {
				r.noteHead(e)
			}
			if isDir && r.o.Include.MayMatchBelow(sp) {
				child := r.newDir(pd, p, sp, e) // created only if something below is
				err := r.walk(e.Subtree, child, false)
				child.done()
				if err != nil {
					return err
				}
			}
			continue
		}
		if err := r.ensure(pd); err != nil {
			r.fail(pd.snap, err)
			return nil
		}
		if err := r.entry(e, p, sp, pd); err != nil {
			if r.ctx.Err() != nil {
				return r.ctx.Err()
			}
			r.fail(sp, err)
		}
	}
	return nil
}

// ensure creates pd and its ancestors if not done yet.
func (r *runner) ensure(pd *pdir) error {
	if pd.created {
		return nil
	}
	if err := r.ensure(pd.parent); err != nil {
		return err
	}
	keep, err := r.mkdir(pd.path, pd.ent, pd.snap)
	if err != nil {
		return err
	}
	pd.created, pd.keep = true, keep
	return nil
}

func (r *runner) entry(e *format.Entry, p, sp string, pd *pdir) error {
	switch e.Type {
	case format.TypeDir:
		r.res.Dirs++
		keep, err := r.mkdir(p, e, sp)
		if err != nil {
			return err
		}
		child := r.newDir(pd, p, sp, e)
		child.created, child.keep = true, keep
		err = r.walk(e.Subtree, child, true)
		child.done()
		return err
	case format.TypeFile:
		r.res.Files++
		if e.LinkID != 0 && !e.LinkHead {
			return r.member(e, p, sp, pd)
		}
		skip, err := r.prepare(p, e, sp, OpCreate)
		if err != nil || skip {
			if skip && e.LinkHead {
				r.links[e.LinkID] = &linkState{path: p, head: e}
			}
			return err
		}
		if err := r.file(e, e, p, sp, pd); err != nil {
			return err
		}
		if e.LinkHead { // the file exists now: members can link to it
			r.links[e.LinkID] = &linkState{path: p, head: e}
		}
		return nil
	case format.TypeSymlink, format.TypeFIFO:
		r.res.Other++
		skip, err := r.prepare(p, e, sp, OpCreate)
		if err != nil || skip || !r.write {
			return err
		}
		if e.Type == format.TypeSymlink {
			err = os.Symlink(string(e.Target), p)
		} else if err = syscall.Mkfifo(p, e.Mode&0o777); err != nil {
			err = &os.PathError{Op: "mkfifo", Path: p, Err: err}
		}
		if err != nil {
			return err
		}
		return r.meta(e, p, sp)
	case format.TypeChar, format.TypeBlock:
		if r.target != "" && !r.root {
			r.res.Skipped++
			r.act(OpIgnore, sp, e)
			if r.write {
				r.fails.add("device", "not restored: needs root", sp)
			}
			return nil
		}
		r.res.Other++
		skip, err := r.prepare(p, e, sp, OpCreate)
		if err != nil || skip || !r.write {
			return err
		}
		typ := uint32(unix.S_IFCHR)
		if e.Type == format.TypeBlock {
			typ = unix.S_IFBLK
		}
		if err := unix.Mknod(p, typ|e.Mode&0o7777, int(e.Rdev)); err != nil { //nolint:gosec // dev_t fits int on Linux 64-bit
			return &os.PathError{Op: "mknod", Path: p, Err: err}
		}
		return r.meta(e, p, sp)
	default: // sockets: never restored (S-1.9)
		r.res.Skipped++
		r.act(OpIgnore, sp, e)
		return nil
	}
}

// mkdir creates directory p for entry e; keep reports an existing dir that
// the policy leaves untouched (no metadata).
func (r *runner) mkdir(p string, e *format.Entry, sp string) (keep bool, err error) {
	if r.target == "" {
		return false, nil // verify
	}
	fi, err := os.Lstat(p)
	switch {
	case errors.Is(err, os.ErrNotExist):
		r.act(OpCreate, sp, e)
		if !r.write {
			return false, nil
		}
		return false, os.Mkdir(p, 0o700)
	case err != nil:
		return false, err
	case fi.IsDir():
		// Existing dirs are entered under every policy (a partial restore
		// into a used target, a restore to /); refuse and skip leave their
		// metadata alone, overwrite and changed restore it.
		return r.o.Existing == Refuse || r.o.Existing == Skip, nil
	case r.o.Existing == Overwrite: // a non-dir where the dir goes
		r.act(OpOverwrite, sp, e)
		if !r.write {
			return false, nil
		}
		if err := os.Remove(p); err != nil {
			return false, err
		}
		return false, os.Mkdir(p, 0o700)
	default:
		return false, fmt.Errorf("%s exists and is not a directory", p)
	}
}

// prepare applies the existing-entry policy to non-directory p. skip means
// the entry stays as it is.
func (r *runner) prepare(p string, e *format.Entry, sp string, op Op) (skip bool, err error) {
	if r.target == "" {
		return false, nil // verify
	}
	fi, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		r.act(op, sp, e)
		return false, nil
	}
	if err != nil {
		return false, err
	}
	switch r.o.Existing {
	case Refuse:
		return false, fmt.Errorf("%s exists", p)
	case Skip:
		r.res.Skipped++
		r.act(OpSkip, sp, e)
		return true, nil
	case Changed:
		if same(p, fi, e) {
			r.res.Skipped++
			r.act(OpSkip, sp, e)
			return true, nil
		}
	}
	if fi.IsDir() {
		return false, fmt.Errorf("%s is a directory", p)
	}
	if op == OpCreate {
		op = OpOverwrite
	}
	r.act(op, sp, e)
	if !r.write {
		return false, nil
	}
	return false, os.Remove(p) // never write through: other hardlinks keep their content
}

// same reports whether existing fi at p matches e closely enough for
// Changed: type, and size + mtime for files, target for symlinks.
func same(p string, fi os.FileInfo, e *format.Entry) bool {
	m := fi.Mode()
	switch e.Type {
	case format.TypeFile:
		return m.IsRegular() && fi.Size() == int64(e.Size) && fi.ModTime().UnixNano() == e.MtimeNs //nolint:gosec // size from a validated entry
	case format.TypeSymlink:
		t, err := os.Readlink(p)
		return m&os.ModeSymlink != 0 && err == nil && t == string(e.Target)
	case format.TypeFIFO:
		return m&os.ModeNamedPipe != 0
	case format.TypeChar, format.TypeBlock:
		st, ok := fi.Sys().(*syscall.Stat_t)
		return ok && m&os.ModeDevice != 0 && st.Rdev == e.Rdev
	}
	return false
}

// noteHead remembers a link head that is not restored itself, for members
// that are (ADR-0007 M-3).
func (r *runner) noteHead(e *format.Entry) {
	if _, ok := r.links[e.LinkID]; !ok {
		r.links[e.LinkID] = &linkState{head: e}
	}
}

// member restores a hardlink member: a link to the group's restored file,
// or, when none was restored, the head's content in its place.
func (r *runner) member(e *format.Entry, p, sp string, pd *pdir) error {
	st := r.links[e.LinkID]
	if st == nil {
		h := r.head(e.LinkID)
		if h == nil {
			return errors.New("hardlink head not found in snapshot")
		}
		st = &linkState{head: h}
		r.links[e.LinkID] = st
	}
	if r.target == "" {
		return nil // verify: the head carries the content
	}
	if st.path != "" {
		skip, err := r.prepare(p, e, sp, OpLink)
		if err != nil || skip || !r.write {
			return err
		}
		if err := os.Link(st.path, p); err != nil {
			return err
		}
		r.res.Linked++
		return nil
	}
	skip, err := r.prepare(p, e, sp, OpCreate)
	if err != nil || skip {
		return err
	}
	if err := r.file(st.head, e, p, sp, pd); err != nil {
		return err
	}
	st.path = p
	return nil
}

// head finds the head of link group id anywhere in the snapshot; the first
// call loads every tree once (only needed when a partial restore selects a
// member but not its head).
func (r *runner) head(id uint64) *format.Entry {
	if r.heads == nil {
		r.heads = map[uint64]*format.Entry{}
		r.scanHeads(r.rootID)
	}
	return r.heads[id]
}

func (r *runner) scanHeads(id crypt.BlockID) {
	t, err := LoadTree(r.src, r.o.Keys, id)
	if err != nil {
		return
	}
	for i := range t.Entries {
		e := &t.Entries[i]
		switch {
		case e.LinkHead:
			r.heads[e.LinkID] = e
		case e.Type == format.TypeDir:
			r.scanHeads(e.Subtree)
		}
	}
}
