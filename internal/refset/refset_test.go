// SPDX-License-Identifier: MIT

package refset

import (
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/format"
	"github.com/maarten-boot/amrta/internal/pack"
)

type blob struct {
	t pack.Type
	b []byte
}

// memStore is a map store; hide makes Missing report IDs as absent.
type memStore struct {
	m    map[crypt.BlockID]blob
	hide map[crypt.BlockID]bool
}

func newStore() *memStore {
	return &memStore{m: map[crypt.BlockID]blob{}, hide: map[crypt.BlockID]bool{}}
}

func (s *memStore) Put(id crypt.BlockID, t pack.Type, b []byte) (bool, error) {
	_, ok := s.m[id]
	s.m[id] = blob{t, append([]byte(nil), b...)}
	return !ok, nil
}

func (s *memStore) Get(id crypt.BlockID) ([]byte, pack.Type, error) {
	x, ok := s.m[id]
	if !ok {
		return nil, 0, errors.New("not found")
	}
	return x.b, x.t, nil
}

func (s *memStore) Missing(ids []crypt.BlockID) ([]crypt.BlockID, error) {
	var out []crypt.BlockID
	for _, id := range ids {
		if s.hide[id] {
			out = append(out, id)
		}
	}
	return out, nil
}

func id(n uint64) crypt.BlockID {
	var b crypt.BlockID
	binary.BigEndian.PutUint64(b[:], n*0x9e3779b97f4a7c15) // spread, not sorted
	b[31] = byte(n)
	return b
}

var snap = crypt.BlockID{7}

// T-184 → S-8.5, S-20.6: IDs spill to sorted run files and merge into
// RefParts: duplicates across and within runs dropped, parts full and in
// order, RefList verifies, run files removed on Close.
func TestWriteSplit(t *testing.T) {
	s, err := New(t.TempDir(), 100, 64)
	if err != nil {
		t.Fatal(err)
	}
	const n = 1000
	order := rand.New(rand.NewPCG(1, 2)).Perm(3 * n)
	for _, i := range order {
		s.Add(id(uint64(i % n)))
	}
	runs, _ := os.ReadDir(s.Dir())
	if len(runs) < 20 {
		t.Fatalf("%d run files for %d adds of 100-ID buffers", len(runs), 3*n)
	}
	st := newStore()
	rlID, count, err := s.Write(st, snap)
	if err != nil || count != n {
		t.Fatalf("write: %d %v", count, err)
	}
	b, _, _ := st.Get(rlID)
	rl, err := format.UnmarshalRefList(b)
	if err != nil || len(rl.Parts) != (n+63)/64 {
		t.Fatalf("reflist: %+v %v", rl, err)
	}
	var got []crypt.BlockID
	err = format.WalkRefList(rl, func(x crypt.BlockID) ([]byte, error) { b, _, err := st.Get(x); return b, err },
		func(ids []crypt.BlockID) error { got = append(got, ids...); return nil })
	if err != nil {
		t.Fatal(err)
	}
	want := make([]crypt.BlockID, n)
	for i := range want {
		want[i] = id(uint64(i))
	}
	format.SortIDs(want)
	if !slices.Equal(got, want) {
		t.Fatal("merged set differs")
	}
	if c, err := Verify(st, rlID, snap); err != nil || c != n {
		t.Fatalf("verify: %d %v", c, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.Dir()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("run dir left: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Errorf("second close: %v", err)
	}
}

// T-184: a set that never spills, with one ID; default sizes.
func TestWriteSmall(t *testing.T) {
	s, err := New(t.TempDir(), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	s.Add(id(1))
	s.Add(id(1))
	st := newStore()
	rlID, count, err := s.Write(st, snap)
	if err != nil || count != 1 {
		t.Fatalf("%d %v", count, err)
	}
	if _, err := Verify(st, rlID, snap); err != nil {
		t.Fatal(err)
	}
}

// T-185 → S-8.5: Verify reports missing blocks, foreign or damaged lists.
func TestVerifyErrors(t *testing.T) {
	s, err := New(t.TempDir(), 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	for i := range 5 {
		s.Add(id(uint64(i)))
	}
	st := newStore()
	rlID, _, err := s.Write(st, snap)
	if err != nil {
		t.Fatal(err)
	}
	st.hide[id(3)] = true
	if _, err := Verify(st, rlID, snap); !errors.Is(err, ErrMissing) {
		t.Errorf("missing block: %v", err)
	}
	delete(st.hide, id(3))
	if _, err := Verify(st, rlID, crypt.BlockID{8}); !errors.Is(err, format.ErrFormat) {
		t.Errorf("other snapshot: %v", err)
	}
	if _, err := Verify(st, crypt.BlockID{9}, snap); err == nil {
		t.Error("absent reflist accepted")
	}
	x := st.m[rlID]
	st.m[rlID] = blob{pack.TypeMeta, x.b}
	if _, err := Verify(st, rlID, snap); !errors.Is(err, format.ErrFormat) {
		t.Errorf("wrong type: %v", err)
	}
	st.m[rlID] = blob{pack.TypePlain, append(append([]byte(nil), x.b...), 0)}
	if _, err := Verify(st, rlID, snap); !errors.Is(err, format.ErrFormat) {
		t.Errorf("tampered: %v", err)
	}
}

// T-186 → S-20.6: run dirs of dead processes are removed, others kept;
// an unusable base falls back to $TMPDIR.
func TestRunDirs(t *testing.T) {
	base := t.TempDir()
	runs := filepath.Join(base, "runs")
	dead := filepath.Join(runs, "2147483646-x") // above pid_max: no such process
	live := filepath.Join(runs, strconv.Itoa(os.Getpid())+"-y")
	other := filepath.Join(runs, "keep")
	for _, d := range []string{dead, live, other} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	s, err := New(base, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if filepath.Dir(s.Dir()) != runs {
		t.Errorf("run dir %s not below %s", s.Dir(), runs)
	}
	for d, want := range map[string]bool{dead: false, live: true, other: true} {
		if _, err := os.Stat(d); (err == nil) != want {
			t.Errorf("%s exists=%v, want %v", filepath.Base(d), err == nil, want)
		}
	}

	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{file, ""} {
		s2, err := New(b, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Dir(s2.Dir()) != filepath.Join(os.TempDir(), "amrta-runs") {
			t.Errorf("base %q: fallback dir %s", b, s2.Dir())
		}
		_ = s2.Close()
	}
}

// T-186: a run that cannot be written fails Write; Close still cleans up.
func TestSpillError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores dir permissions")
	}
	s, err := New(t.TempDir(), 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.Dir(), 0o500); err != nil {
		t.Fatal(err)
	}
	for i := range 35 {
		s.Add(id(uint64(i)))
	}
	if _, _, err := s.Write(newStore(), snap); err == nil {
		t.Error("write with failed spill succeeded")
	}
	_ = os.Chmod(s.Dir(), 0o700)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}
