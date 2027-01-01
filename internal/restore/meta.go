// SPDX-License-Identifier: MIT

package restore

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"slices"
	"strconv"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/maarten-boot/amrta/internal/format"
)

// meta applies the metadata of e to p in the order of ADR-0007 R-1: owner
// (root only), xattrs, mode, times. chown clears setuid bits and some
// xattrs (capabilities), so it comes first; times come last. Owner and
// xattr failures are warnings, mode and time failures errors.
func (r *runner) meta(e *format.Entry, p, sp string) error {
	if !r.write {
		return nil
	}
	if r.root {
		uid, gid := r.owners.ids(e)
		if err := os.Lchown(p, uid, gid); err != nil {
			r.fails.add("owner", errText(err), sp)
		}
	}
	for _, x := range e.Xattrs {
		if err := unix.Lsetxattr(p, string(x.Name), x.Value, 0); err != nil {
			r.fails.add("xattr "+string(x.Name), errText(err), sp)
		}
	}
	if e.Type != format.TypeSymlink {
		if err := os.Chmod(p, os.FileMode(e.Mode&0o777)|modeBits(e.Mode)); err != nil {
			return err
		}
	}
	at := e.AtimeNs
	if at == 0 {
		at = e.MtimeNs // not recorded (ADR-0006 P-15)
	}
	ts := []unix.Timespec{unix.NsecToTimespec(at), unix.NsecToTimespec(e.MtimeNs)}
	if err := unix.UtimesNanoAt(unix.AT_FDCWD, p, ts, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return &os.PathError{Op: "utimensat", Path: p, Err: err}
	}
	return nil
}

func errText(err error) string {
	var pe *os.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return err.Error()
}

func modeBits(m uint32) os.FileMode {
	var fm os.FileMode
	if m&syscall.S_ISUID != 0 {
		fm |= os.ModeSetuid
	}
	if m&syscall.S_ISGID != 0 {
		fm |= os.ModeSetgid
	}
	if m&syscall.S_ISVTX != 0 {
		fm |= os.ModeSticky
	}
	return fm
}

// owners maps recorded owners to ids on this host (ADR-0007 R-1): the name
// when it exists here, else the recorded number.
type owners struct {
	numeric       bool
	mu            sync.Mutex
	users, groups map[string]int // -1 = name unknown here
}

func newOwners(numeric bool) *owners {
	return &owners{numeric: numeric, users: map[string]int{}, groups: map[string]int{}}
}

func (o *owners) ids(e *format.Entry) (uid, gid int) {
	uid, gid = int(e.UID), int(e.GID)
	if o.numeric {
		return uid, gid
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if id := lookupID(o.users, e.User, func(n string) (string, error) {
		u, err := user.Lookup(n)
		if err != nil {
			return "", err
		}
		return u.Uid, nil
	}); id >= 0 {
		uid = id
	}
	if id := lookupID(o.groups, e.Group, func(n string) (string, error) {
		g, err := user.LookupGroup(n)
		if err != nil {
			return "", err
		}
		return g.Gid, nil
	}); id >= 0 {
		gid = id
	}
	return uid, gid
}

func lookupID(cache map[string]int, name string, look func(string) (string, error)) int {
	if name == "" {
		return -1
	}
	if id, ok := cache[name]; ok {
		return id
	}
	id := -1
	if s, err := look(name); err == nil {
		if n, err := strconv.Atoi(s); err == nil {
			id = n
		}
	}
	cache[name] = id
	return id
}

// failures groups repeated metadata failures (an SELinux label refused on
// every file of a restore as non-root) into one warning per kind and cause.
type failures struct {
	mu    sync.Mutex
	order []string
	byKey map[string]*failure
}

type failure struct {
	kind, cause, first string
	n                  int
}

func newFailures() *failures { return &failures{byKey: map[string]*failure{}} }

func (f *failures) add(kind, cause, path string) {
	k := kind + "\x00" + cause
	f.mu.Lock()
	defer f.mu.Unlock()
	if x, ok := f.byKey[k]; ok {
		x.n++
		return
	}
	f.byKey[k] = &failure{kind: kind, cause: cause, first: path, n: 1}
	f.order = append(f.order, k)
}

func (f *failures) summary() []EntryError {
	out := make([]EntryError, 0, len(f.order))
	for _, k := range slices.Clone(f.order) {
		x := f.byKey[k]
		msg := x.kind + ": " + x.cause
		if x.n > 1 {
			msg += fmt.Sprintf(" (%d entries, first shown)", x.n)
		}
		out = append(out, EntryError{Path: x.first, Err: errors.New(msg)})
	}
	return out
}
