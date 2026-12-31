// SPDX-License-Identifier: MIT

package index

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/cockroachdb/pebble/v2"

	"github.com/maarten-boot/amrta/internal/pack"
)

func id(b byte) pack.ID {
	var i pack.ID
	i[0], i[31] = b, ^b
	return i
}

func open(t *testing.T, dir string, ro bool) Store {
	t.Helper()
	s, err := Open(dir, Options{ReadOnly: ro})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// T-133: put/get/missing; values survive reopen; pack numbers persist.
func TestCommitGetMissing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "idx")
	s := open(t, dir, false)
	if n := s.NextPackNum(); n != 1 {
		t.Fatalf("first pack number %d", n)
	}
	n2 := s.NextPackNum()
	entries := []pack.Entry{
		{ID: id(1), Type: pack.TypeChunk, Offset: 8, Length: 100},
		{ID: id(2), Type: pack.TypeChunk, Offset: 161, Length: 7},
	}
	p := PackInfo{Num: n2, Name: [32]byte{9}, Size: 230, Kind: pack.KindData, Count: 2, CreatedNs: 42}
	if err := s.Commit(p, entries); err != nil {
		t.Fatal(err)
	}
	l, ok, err := s.Get(id(2))
	if err != nil || !ok || l != (Loc{Pack: n2, Offset: 161, Length: 7, Type: pack.TypeChunk}) {
		t.Fatalf("Get = %+v %v %v", l, ok, err)
	}
	if e := l.Entry(id(2)); e != entries[1] {
		t.Fatalf("Entry = %+v", e)
	}
	if _, ok, _ := s.Get(id(3)); ok {
		t.Fatal("absent ID found")
	}
	miss, err := s.Missing([]pack.ID{id(3), id(1), id(4), id(2)})
	if err != nil || len(miss) != 2 || miss[0] != id(3) || miss[1] != id(4) {
		t.Fatalf("Missing = %v %v", miss, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s = open(t, dir, true)
	defer func() { _ = s.Close() }()
	if _, ok, _ := s.Get(id(1)); !ok {
		t.Fatal("entry lost after reopen")
	}
	if n := s.NextPackNum(); n != n2+1 {
		t.Fatalf("next pack after reopen %d, want %d", n, n2+1)
	}
	var packs []PackInfo
	if err := s.Packs(func(p PackInfo) error { packs = append(packs, p); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(packs) != 1 || packs[0] != p {
		t.Fatalf("Packs = %+v", packs)
	}
	var blocks int
	if err := s.Blocks(func(pack.ID, Loc) error { blocks++; return nil }); err != nil || blocks != 2 {
		t.Fatalf("Blocks = %d %v", blocks, err)
	}
	stop := errors.New("stop")
	if err := s.Blocks(func(pack.ID, Loc) error { return stop }); !errors.Is(err, stop) {
		t.Fatalf("callback error not returned: %v", err)
	}
	if err := s.Commit(PackInfo{Num: 7, Kind: pack.KindData}, nil); err == nil {
		t.Fatal("commit on read-only store succeeded")
	}
}

func TestSnapshots(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "idx"), false)
	defer func() { _ = s.Close() }()
	a, b := [ClientIDSize]byte{1}, [ClientIDSize]byte{2}
	refs := []SnapshotRef{
		{Client: b, TimeNs: 10, ID: [32]byte{1}, RefList: [32]byte{11}},
		{Client: a, TimeNs: 30, ID: [32]byte{2}, RefList: [32]byte{12}},
		{Client: a, TimeNs: 20, ID: [32]byte{3}, RefList: [32]byte{13}},
	}
	for _, r := range refs {
		if err := s.AddSnapshot(r); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.Snapshots(&a)
	if err != nil || len(got) != 2 || got[0] != refs[2] || got[1] != refs[1] {
		t.Fatalf("Snapshots(a) = %+v %v", got, err)
	}
	all, _ := s.Snapshots(nil)
	if len(all) != 3 || all[0] != refs[0] || all[2] != refs[1] {
		t.Fatalf("Snapshots(nil) = %+v", all)
	}
	if err := s.AddSnapshot(SnapshotRef{TimeNs: -1}); !errors.Is(err, ErrFormat) {
		t.Fatalf("negative time err = %v", err)
	}
}

func TestOpenErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := Open(filepath.Join(dir, "none"), Options{ReadOnly: true}); err == nil {
		t.Fatal("read-only open of missing index succeeded")
	}
	// Foreign Pebble DB with a different version.
	p := filepath.Join(dir, "v9")
	db, err := pebble.Open(p, &pebble.Options{})
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Set(metaVersion, []byte{9}, pebble.Sync)
	_ = db.Close()
	if _, err := Open(p, Options{}); !errors.Is(err, ErrVersion) {
		t.Fatalf("version 9 err = %v", err)
	}
	s := open(t, filepath.Join(dir, "ok"), false)
	defer func() { _ = s.Close() }()
	if err := s.Commit(PackInfo{Num: 0}, nil); !errors.Is(err, ErrFormat) {
		t.Fatalf("pack 0 err = %v", err)
	}
}

func TestCorruptValues(t *testing.T) {
	p := filepath.Join(t.TempDir(), "idx")
	s := open(t, p, false)
	_ = s.Close()
	db, _ := pebble.Open(p, &pebble.Options{})
	_ = db.Set(blockKey(id(1)), []byte{1, 2, 3}, pebble.Sync)
	_ = db.Set(packKey(5), []byte{1}, pebble.Sync)
	_ = db.Set([]byte{prefixSnapshot, 1}, nil, pebble.Sync)
	_ = db.Close()
	s = open(t, p, false)
	defer func() { _ = s.Close() }()
	if _, _, err := s.Get(id(1)); !errors.Is(err, ErrFormat) {
		t.Fatalf("bad block value err = %v", err)
	}
	if err := s.Blocks(func(pack.ID, Loc) error { return nil }); !errors.Is(err, ErrFormat) {
		t.Fatalf("Blocks err = %v", err)
	}
	if err := s.Packs(func(PackInfo) error { return nil }); !errors.Is(err, ErrFormat) {
		t.Fatalf("Packs err = %v", err)
	}
	if _, err := s.Snapshots(nil); !errors.Is(err, ErrFormat) {
		t.Fatalf("Snapshots err = %v", err)
	}
}

// T-132 part: index value layouts are frozen.
func TestValueLayout(t *testing.T) {
	l := Loc{Pack: 0x01020304, Offset: 0x05060708, Length: 0x090a0b0c, Type: pack.TypeMeta}
	want := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 2}
	if got := l.bytes(); string(got) != string(want) {
		t.Fatalf("Loc bytes % x", got)
	}
	p := PackInfo{Num: 3, Name: [32]byte{0xAA}, Size: 1, Kind: pack.KindMeta, Count: 2, CreatedNs: 3}
	back, err := parsePackInfo(3, p.bytes())
	if err != nil || back != p || len(p.bytes()) != 53 {
		t.Fatalf("PackInfo round trip %+v %v", back, err)
	}
}

func BenchmarkMissing(b *testing.B) {
	s, _ := Open(filepath.Join(b.TempDir(), "idx"), Options{})
	defer func() { _ = s.Close() }()
	var es []pack.Entry
	for i := range 10000 {
		var x pack.ID
		x[0], x[1] = byte(i), byte(i>>8)
		es = append(es, pack.Entry{ID: x, Type: pack.TypeChunk})
	}
	_ = s.Commit(PackInfo{Num: 1, Kind: pack.KindData}, es)
	ids := make([]pack.ID, 1000)
	for i := range ids {
		ids[i][0], ids[i][1], ids[i][2] = byte(i), byte(i>>8), 1
	}
	b.ResetTimer()
	for b.Loop() {
		_, _ = s.Missing(ids)
	}
}
