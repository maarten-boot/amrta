// SPDX-License-Identifier: MIT

// Package refset collects the block IDs a backup run references without
// keeping them in memory, and writes them as a split RefList (ADR-0008):
// full buffers are sorted by a spill goroutine into run files, and at the
// end the runs are merged into RefParts. Verify checks a stored RefList.
package refset

import (
	"bufio"
	"container/heap"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"lukechampine.com/blake3"

	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/format"
	"github.com/maarten-boot/amrta/internal/pack"
)

// Putter stores blocks: the repository now, the server in M4.
type Putter interface {
	Put(id crypt.BlockID, t pack.Type, blob []byte) (added bool, err error)
}

// Set is the ID set of one run. Add is not safe for concurrent use (the
// backup engine calls it under its mutex); the spill goroutine works on the
// other buffer meanwhile.
type Set struct {
	dir     string
	partIDs int
	cur     []crypt.BlockID
	spare   chan []crypt.BlockID
	spill   chan []crypt.BlockID
	done    chan struct{}
	closed  bool
	runs    []string // written by the spiller; read after done
	err     error    // spiller's first error; read after done
	removed bool
}

// New starts a set whose run files live in a fresh dir below base/runs, or
// below $TMPDIR/amrta-runs when base is empty or cannot be written
// (ADR-0008 Q-3). bufIDs is the buffer size in IDs (two buffers), partIDs
// the IDs per RefPart; 0 means format.MaxRefPartIDs for either. Run dirs
// left by processes that are gone are removed.
func New(base string, bufIDs, partIDs int) (*Set, error) {
	if bufIDs <= 0 {
		bufIDs = format.MaxRefPartIDs
	}
	if partIDs <= 0 || partIDs > format.MaxRefPartIDs {
		partIDs = format.MaxRefPartIDs
	}
	var dir string
	err := errors.New("no base dir")
	if base != "" {
		dir, err = runDir(filepath.Join(base, "runs"))
	}
	if err != nil {
		if dir, err = runDir(filepath.Join(os.TempDir(), "amrta-runs")); err != nil {
			return nil, fmt.Errorf("refset: %w", err)
		}
	}
	s := &Set{
		dir: dir, partIDs: partIDs,
		cur:   make([]crypt.BlockID, 0, bufIDs),
		spare: make(chan []crypt.BlockID, 1),
		spill: make(chan []crypt.BlockID),
		done:  make(chan struct{}),
	}
	s.spare <- make([]crypt.BlockID, 0, bufIDs)
	go s.spiller()
	return s, nil
}

// runDir cleans stale run dirs in parent and makes a new one named after
// this process.
func runDir(parent string) (string, error) {
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", err
	}
	cleanStale(parent)
	return os.MkdirTemp(parent, strconv.Itoa(os.Getpid())+"-")
}

// cleanStale removes run dirs whose process (the number before the dash)
// no longer exists. Other names and live processes are left alone.
func cleanStale(parent string) {
	ents, err := os.ReadDir(parent)
	if err != nil {
		return
	}
	for _, e := range ents {
		p, _, ok := strings.Cut(e.Name(), "-")
		pid, err := strconv.Atoi(p)
		if !ok || err != nil || pid <= 0 || !e.IsDir() {
			continue
		}
		if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			_ = os.RemoveAll(filepath.Join(parent, e.Name()))
		}
	}
}

// Dir is the run-file directory (for tests and diagnostics).
func (s *Set) Dir() string { return s.dir }

// Add records id. When the buffer is full it goes to the spill goroutine,
// and Add waits until the other buffer is free.
func (s *Set) Add(id crypt.BlockID) {
	s.cur = append(s.cur, id)
	if len(s.cur) == cap(s.cur) {
		s.spill <- s.cur
		s.cur = <-s.spare
	}
}

func (s *Set) spiller() {
	defer close(s.done)
	for buf := range s.spill {
		if s.err == nil {
			if err := s.writeRun(buf); err != nil {
				s.err = err
			}
		}
		s.spare <- buf[:0]
	}
}

// sortUnique sorts ids and drops duplicates in place.
func sortUnique(ids []crypt.BlockID) []crypt.BlockID {
	format.SortIDs(ids)
	return slices.Compact(ids)
}

func (s *Set) writeRun(buf []crypt.BlockID) error {
	buf = sortUnique(buf)
	p := filepath.Join(s.dir, fmt.Sprintf("run-%06d", len(s.runs)))
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // our own run dir
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(f, 256<<10)
	for i := range buf {
		if _, err := w.Write(buf[i][:]); err != nil {
			_ = f.Close()
			return err
		}
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	s.runs = append(s.runs, p)
	return nil
}

// stop ends the spill goroutine and returns its error.
func (s *Set) stop() error {
	if !s.closed {
		s.closed = true
		close(s.spill)
		<-s.done
	}
	if s.err != nil {
		return fmt.Errorf("refset: spill: %w", s.err)
	}
	return nil
}

// Write merges all IDs into RefParts of snapshot, stores them and then the
// RefList, and returns the RefList's plain ID and the number of distinct
// IDs. Call it once, after the last Add.
func (s *Set) Write(p Putter, snapshot crypt.BlockID) (crypt.BlockID, uint64, error) {
	if err := s.stop(); err != nil {
		return crypt.BlockID{}, 0, err
	}
	m := &merger{}
	defer m.close()
	for _, r := range s.runs {
		if err := m.addFile(r); err != nil {
			return crypt.BlockID{}, 0, err
		}
	}
	m.addSlice(sortUnique(s.cur))
	s.cur = nil
	heap.Init(m)

	var parts []crypt.BlockID
	var count uint64
	part := make([]crypt.BlockID, 0, s.partIDs)
	flush := func() error {
		b, err := format.Marshal(format.NewRefPart(snapshot, part))
		if err != nil {
			return err
		}
		id := crypt.BlockID(blake3.Sum256(b))
		if _, err := p.Put(id, pack.TypePlain, b); err != nil {
			return err
		}
		parts = append(parts, id)
		part = part[:0]
		return nil
	}
	var last crypt.BlockID
	for m.Len() > 0 {
		id := m.srcs[0].head
		if err := m.advance(); err != nil {
			return crypt.BlockID{}, 0, err
		}
		if count > 0 && id == last {
			continue
		}
		last = id
		count++
		part = append(part, id)
		if len(part) == s.partIDs {
			if err := flush(); err != nil {
				return crypt.BlockID{}, 0, err
			}
		}
	}
	if len(part) > 0 {
		if err := flush(); err != nil {
			return crypt.BlockID{}, 0, err
		}
	}
	b, err := format.Marshal(format.NewRefList(snapshot, parts, count))
	if err != nil {
		return crypt.BlockID{}, 0, err
	}
	id := crypt.BlockID(blake3.Sum256(b))
	if _, err := p.Put(id, pack.TypePlain, b); err != nil {
		return crypt.BlockID{}, 0, err
	}
	return id, count, nil
}

// Close stops the spill goroutine and removes the run files. Safe to call
// more than once, and after Write.
func (s *Set) Close() error {
	_ = s.stop()
	if s.removed {
		return nil
	}
	s.removed = true
	return os.RemoveAll(s.dir)
}

// source is one sorted run: a file or the last in-memory buffer.
type source struct {
	head crypt.BlockID
	r    *bufio.Reader
	f    *os.File
	mem  []crypt.BlockID
}

func (src *source) next() (bool, error) {
	if src.r == nil {
		if len(src.mem) == 0 {
			return false, nil
		}
		src.head, src.mem = src.mem[0], src.mem[1:]
		return true, nil
	}
	_, err := io.ReadFull(src.r, src.head[:])
	if errors.Is(err, io.EOF) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("refset: read run: %w", err)
	}
	return true, nil
}

// merger is a min-heap of sources by head ID.
type merger struct{ srcs []*source }

func (m *merger) Len() int { return len(m.srcs) }
func (m *merger) Less(i, j int) bool {
	a, b := &m.srcs[i].head, &m.srcs[j].head
	return string(a[:]) < string(b[:])
}
func (m *merger) Swap(i, j int) { m.srcs[i], m.srcs[j] = m.srcs[j], m.srcs[i] }
func (m *merger) Push(x any)    { m.srcs = append(m.srcs, x.(*source)) } //nolint:forcetypeassert // heap contract
func (m *merger) Pop() any {
	n := len(m.srcs) - 1
	x := m.srcs[n]
	m.srcs = m.srcs[:n]
	return x
}

func (m *merger) add(src *source) error {
	ok, err := src.next()
	if err != nil || !ok {
		return err
	}
	m.srcs = append(m.srcs, src)
	return nil
}

func (m *merger) addFile(p string) error {
	f, err := os.Open(p) //nolint:gosec // our own run file
	if err != nil {
		return fmt.Errorf("refset: %w", err)
	}
	src := &source{f: f, r: bufio.NewReaderSize(f, 64<<10)}
	if err := m.add(src); err != nil {
		_ = f.Close()
		return err
	}
	if len(m.srcs) == 0 || m.srcs[len(m.srcs)-1] != src {
		_ = f.Close() // empty run
	}
	return nil
}

func (m *merger) addSlice(ids []crypt.BlockID) { _ = m.add(&source{mem: ids}) }

// advance moves the smallest source to its next ID.
func (m *merger) advance() error {
	src := m.srcs[0]
	ok, err := src.next()
	if err != nil {
		return err
	}
	if ok {
		heap.Fix(m, 0)
		return nil
	}
	heap.Pop(m)
	if src.f != nil {
		_ = src.f.Close()
	}
	return nil
}

func (m *merger) close() {
	for _, src := range m.srcs {
		if src.f != nil {
			_ = src.f.Close()
		}
	}
	m.srcs = nil
}

// Source reads what Verify needs: the repository now, the server in M4.
type Source interface {
	Get(id crypt.BlockID) ([]byte, pack.Type, error)
	Missing(ids []crypt.BlockID) ([]crypt.BlockID, error)
}

// ErrMissing reports referenced blocks that are not stored.
var ErrMissing = errors.New("refset: referenced blocks missing")

// Verify loads the RefList rlID of snapshot and checks it (ADR-0008 D-1):
// plain object named by its hash, of that snapshot, every part stored and
// valid, parts in ID order, count right, and every listed block stored. It
// returns the number of IDs.
func Verify(src Source, rlID, snapshot crypt.BlockID) (uint64, error) {
	get := func(id crypt.BlockID) ([]byte, error) {
		b, t, err := src.Get(id)
		if err != nil {
			return nil, err
		}
		if t != pack.TypePlain {
			return nil, fmt.Errorf("%w: block %s is type %d, want plain", format.ErrFormat, id, t)
		}
		return b, nil
	}
	b, err := get(rlID)
	if err != nil {
		return 0, fmt.Errorf("reflist: %w", err)
	}
	if blake3.Sum256(b) != rlID {
		return 0, fmt.Errorf("%w: reflist does not match its ID", format.ErrFormat)
	}
	rl, err := format.UnmarshalRefList(b)
	if err != nil {
		return 0, err
	}
	if rl.Snapshot != snapshot {
		return 0, fmt.Errorf("%w: reflist belongs to snapshot %s", format.ErrFormat, rl.Snapshot)
	}
	var missing uint64
	var first crypt.BlockID
	err = format.WalkRefList(rl, get, func(ids []crypt.BlockID) error {
		for len(ids) > 0 {
			n := min(len(ids), 8192)
			miss, err := src.Missing(ids[:n])
			if err != nil {
				return err
			}
			if len(miss) > 0 && missing == 0 {
				first = miss[0]
			}
			missing += uint64(len(miss))
			ids = ids[n:]
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if missing > 0 {
		return rl.Count, fmt.Errorf("%w: %d, first %s", ErrMissing, missing, first)
	}
	return rl.Count, nil
}
