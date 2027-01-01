// SPDX-License-Identifier: MIT

package format

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/maarten-boot/amrta/internal/classify"
	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/hash"
)

func bid(b byte) crypt.BlockID {
	var id crypt.BlockID
	for i := range id {
		id[i] = b
	}
	return id
}

func fileEntry(name string, content ...[]byte) Entry {
	e := Entry{Name: []byte(name), Type: TypeFile, Mode: 0o644, UID: 1000, GID: 1000, User: "u", Group: "g", MtimeNs: 1_700_000_000_123_456_789, Class: classify.Default}
	h := hash.New()
	for i, c := range content {
		_, _ = h.Write(c)
		e.Chunks = append(e.Chunks, ChunkRef{Key: hash.Sum(c), ID: bid(byte(i + 1)), Mode: crypt.Full})
		e.Size += uint64(len(c))
	}
	e.FileKey = h.Key()
	return e
}

func sampleTree() *Tree {
	t := NewTree()
	f := fileEntry("a.txt", []byte("hello "), []byte("world"))
	f.Xattrs = []Xattr{{Name: []byte("security.selinux"), Value: []byte("system_u:object_r:etc_t:s0\x00")}, {Name: []byte("system.posix_acl_access"), Value: []byte{2, 0, 0, 0}}}
	sparse := fileEntry("disk.img", []byte("data"))
	sparse.Holes = []Extent{{Off: 4, Len: 1 << 30}}
	sparse.Size += 1 << 30
	sparse.Class = classify.Fixed
	t.Entries = []Entry{
		f,
		{Name: []byte("bin"), Type: TypeSymlink, Mode: 0o777, Target: []byte("usr/bin")},
		{Name: []byte("dev-null"), Type: TypeChar, Mode: 0o666, Rdev: 0x103},
		sparse,
		{Name: []byte("empty"), Type: TypeFile, Mode: 0o600, Class: classify.Default},
		{Name: []byte("etc"), Type: TypeDir, Mode: 0o755, Subtree: bid(9)},
		{Name: []byte("fifo"), Type: TypeFIFO, Mode: 0o600},
		{Name: []byte("link1"), Type: TypeFile, Mode: 0o644, LinkID: 1},
		{Name: []byte{'n', 0xff, 0xfe}, Type: TypeFIFO}, // not UTF-8: allowed
	}
	head := fileEntry("z-head", []byte("shared content"))
	head.LinkID, head.LinkHead = 1, true
	head.Chunks[0].Mode, head.Chunks[0].Group = crypt.Shared, 3
	t.Entries = append(t.Entries, head)
	SortEntries(t.Entries)
	return t
}

// T-120 → S-10.4: round trip and deterministic bytes.
func TestTreeRoundTrip(t *testing.T) {
	tr := sampleTree()
	b, err := Marshal(tr)
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnmarshalTree(b)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := Marshal(got)
	if err != nil || !bytes.Equal(b, b2) {
		t.Fatalf("re-encoding differs (%v)", err)
	}
	if !bytes.Equal(got.Entries[len(got.Entries)-2].Name, []byte{'n', 0xff, 0xfe}) {
		t.Fatal("non-UTF-8 name lost")
	}
	if typ, v, err := PeekType(b); typ != TypeTree || v != Version || err != nil {
		t.Fatalf("PeekType = %v %d %v", typ, v, err)
	}
	if cbor.Wellformed(b) != nil {
		t.Fatal("not well-formed CBOR")
	}
}

// Golden: encoding is repository format. Do not update without a version bump.
func TestGolden(t *testing.T) {
	b, err := Marshal(sampleTree())
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	if got := hex.EncodeToString(sum[:]); got != "feb62f61bf235f73e7ecf7e46ca4501719c6484e4e65396d1c88964cf2ca45ae" {
		t.Fatalf("tree encoding sha256 = %s (len %d)", got, len(b))
	}
}

func TestEntryValidation(t *testing.T) {
	good := fileEntry("f", []byte("x"))
	cases := map[string]func(e *Entry){
		"empty name":       func(e *Entry) { e.Name = nil },
		"slash":            func(e *Entry) { e.Name = []byte("a/b") },
		"nul":              func(e *Entry) { e.Name = []byte("a\x00") },
		"dot":              func(e *Entry) { e.Name = []byte(".") },
		"dotdot":           func(e *Entry) { e.Name = []byte("..") },
		"long":             func(e *Entry) { e.Name = bytes.Repeat([]byte("a"), 256) },
		"bad type":         func(e *Entry) { e.Type = 99 },
		"size mismatch":    func(e *Entry) { e.Size++ },
		"filekey mismatch": func(e *Entry) { e.FileKey.Len++ },
		"no class":         func(e *Entry) { e.Class = classify.Invalid },
		"bad chunk mode":   func(e *Entry) { e.Chunks[0].Mode = crypt.Meta },
		"full with group":  func(e *Entry) { e.Chunks[0].Group = 1 },
		"zero chunk":       func(e *Entry) { e.Chunks[0].Key.Len = 0 },
		"subtree on file":  func(e *Entry) { e.Subtree = bid(1) },
		"target on file":   func(e *Entry) { e.Target = []byte("x") },
		"rdev on file":     func(e *Entry) { e.Rdev = 1 },
		"head no link":     func(e *Entry) { e.LinkHead = true },
		"member content":   func(e *Entry) { e.LinkID = 5 },
		"xattr unsorted":   func(e *Entry) { e.Xattrs = []Xattr{{Name: []byte("b")}, {Name: []byte("a")}} },
		"xattr dup":        func(e *Entry) { e.Xattrs = []Xattr{{Name: []byte("a")}, {Name: []byte("a")}} },
		"hole beyond":      func(e *Entry) { e.Holes = []Extent{{Off: 0, Len: 10}} },
		"dir no subtree":   func(e *Entry) { *e = Entry{Name: []byte("d"), Type: TypeDir} },
		"dir with size":    func(e *Entry) { *e = Entry{Name: []byte("d"), Type: TypeDir, Subtree: bid(1), Size: 3} },
		"symlink no tgt":   func(e *Entry) { *e = Entry{Name: []byte("l"), Type: TypeSymlink} },
		"chunks on dir":    func(e *Entry) { e.Type = TypeDir; e.Subtree = bid(1) },
		"rdev on fifo":     func(e *Entry) { *e = Entry{Name: []byte("p"), Type: TypeFIFO, Rdev: 1} },
		"missing filekey":  func(e *Entry) { e.FileKey = hash.Key{Len: e.FileKey.Len} },
	}
	if err := good.Validate(); err != nil {
		t.Fatalf("good entry: %v", err)
	}
	for name, mut := range cases {
		e := fileEntry("f", []byte("x"))
		mut(&e)
		if err := e.Validate(); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	// Overlapping and unsorted holes.
	e := fileEntry("s", []byte("x"))
	e.Holes = []Extent{{Off: 1, Len: 5}, {Off: 3, Len: 5}}
	e.Size += 10
	if err := e.Validate(); !errors.Is(err, ErrFormat) {
		t.Errorf("overlapping holes: %v", err)
	}
}

func TestTreeValidation(t *testing.T) {
	tr := sampleTree()
	tr.Entries[0], tr.Entries[1] = tr.Entries[1], tr.Entries[0]
	if _, err := Marshal(tr); !errors.Is(err, ErrFormat) {
		t.Errorf("unsorted: %v", err)
	}
	tr = sampleTree()
	tr.Entries = append(tr.Entries, tr.Entries[len(tr.Entries)-1])
	if _, err := Marshal(tr); !errors.Is(err, ErrFormat) {
		t.Errorf("duplicate: %v", err)
	}
	tr = sampleTree()
	tr.V = 2
	if _, err := Marshal(tr); !errors.Is(err, ErrFormat) {
		t.Errorf("version: %v", err)
	}
}

func TestCrossTypeAndVersion(t *testing.T) {
	tb, _ := Marshal(sampleTree())
	if _, err := UnmarshalSnapshot(tb); !errors.Is(err, ErrFormat) {
		t.Errorf("tree as snapshot: %v", err)
	}
	// A future version must be refused, not misread.
	future, _ := encMode.Marshal(map[int]any{0: uint8(TypeTree), 1: uint8(2), 2: []any{}})
	if _, err := UnmarshalTree(future); !errors.Is(err, ErrFormat) {
		t.Errorf("future version: %v", err)
	}
	for _, b := range [][]byte{nil, {0xff}, make([]byte, 10), {0xa1, 0x00, 0x02, 0x00, 0x02}} {
		if _, err := UnmarshalTree(b); !errors.Is(err, ErrFormat) {
			t.Errorf("garbage % x: %v", b, err)
		}
	}
	// Explicit zero field and unknown field: valid CBOR, but not canonical.
	nonCanon, _ := encMode.Marshal(map[int]any{0: uint8(TypeTree), 1: uint8(1), 2: []any{map[int]any{1: []byte("p"), 2: 6, 3: 0, 4: 0, 5: 0, 8: 0, 19: make([]byte, 32)}}})
	if _, err := UnmarshalTree(nonCanon); !errors.Is(err, ErrFormat) {
		t.Errorf("explicit zero subtree accepted: %v", err)
	}
	unknown, _ := encMode.Marshal(map[int]any{0: uint8(TypeTree), 1: uint8(1), 2: []any{}, 99: 1})
	if _, err := UnmarshalTree(unknown); !errors.Is(err, ErrFormat) {
		t.Errorf("unknown field accepted: %v", err)
	}
	if _, _, err := PeekType(make([]byte, MaxObjectSize+1)); !errors.Is(err, ErrFormat) {
		t.Error("oversized input accepted")
	}
	for ty, s := range map[Type]string{TypeConfig: "config", TypeTree: "tree", TypeSnapshot: "snapshot", TypeRefList: "reflist", 0: "unknown(0)"} {
		if ty.String() != s {
			t.Errorf("Type(%d) = %q", ty, ty.String())
		}
	}
	for et, s := range map[EntryType]string{TypeFile: "file", TypeSocket: "socket", 0: "unknown(0)", 8: "unknown(8)"} {
		if et.String() != s {
			t.Errorf("EntryType(%d) = %q", et, et.String())
		}
	}
}

func TestConfig(t *testing.T) {
	c := NewConfig(bytes.Repeat([]byte{1}, RepoIDSize), 1_700_000_000_000_000_000)
	b, err := Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := UnmarshalConfig(b)
	if err != nil || c2.ZstdLevel != c.ZstdLevel || c2.ZstdLevel != 1 || c2.Default.Params() != c.Default.Params() {
		t.Fatalf("round trip: %v %+v", err, c2)
	}
	cases := map[string]func(c *Config){
		"repo id":      func(c *Config) { c.RepoID = c.RepoID[:3] },
		"params":       func(c *Config) { c.Default.Avg = 3000 },
		"compressed":   func(c *Config) { c.Compressed.Min = 0 },
		"fixed":        func(c *Config) { c.FixedSize = 1 },
		"level":        func(c *Config) { c.ZstdLevel = 30 },
		"none + level": func(c *Config) { c.Compression = 0 },
		"bad comp":     func(c *Config) { c.Compression = 7 },
		"type":         func(c *Config) { c.T = TypeTree },
	}
	for name, mut := range cases {
		c := NewConfig(bytes.Repeat([]byte{1}, RepoIDSize), 0)
		mut(c)
		if err := c.Validate(); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
	c = NewConfig(bytes.Repeat([]byte{1}, RepoIDSize), 0)
	c.Compression, c.ZstdLevel = 0, 0
	if err := c.Validate(); err != nil {
		t.Errorf("no compression config: %v", err)
	}
}

func TestSnapshot(t *testing.T) {
	s := NewSnapshot()
	s.Hostname, s.Paths, s.TimeNs, s.EndNs, s.Root, s.Program = "host", [][]byte{[]byte("/"), []byte("/home")}, 10, 20, bid(1), "amrta dev"
	s.Tags = []string{"daily"}
	s.Stats = Stats{Files: 3, Dirs: 1, Bytes: 100}
	b, err := Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := UnmarshalSnapshot(b)
	if err != nil || s2.Hostname != "host" || s2.Root != bid(1) || s2.Stats.Files != 3 {
		t.Fatalf("round trip: %v %+v", err, s2)
	}
	cases := map[string]func(s *Snapshot){
		"no root":   func(s *Snapshot) { s.Root = crypt.BlockID{} },
		"no paths":  func(s *Snapshot) { s.Paths = nil },
		"relative":  func(s *Snapshot) { s.Paths = [][]byte{[]byte("home")} },
		"nul":       func(s *Snapshot) { s.Paths = [][]byte{[]byte("/a\x00")} },
		"empty":     func(s *Snapshot) { s.Paths = [][]byte{{}} },
		"end early": func(s *Snapshot) { s.EndNs = 5 },
	}
	for name, mut := range cases {
		s := *s2
		mut(&s)
		if err := s.Validate(); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRefList(t *testing.T) {
	r := NewRefList(bid(7), []crypt.BlockID{bid(3), bid(1), bid(3), bid(2)})
	if len(r.IDs) != 3 || r.IDs[0] != bid(1) || r.IDs[2] != bid(3) {
		t.Fatalf("sort/dedup: %v", r.IDs)
	}
	b, err := Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := UnmarshalRefList(b)
	if err != nil || len(r2.IDs) != 3 {
		t.Fatalf("round trip: %v", err)
	}
	r2.IDs[0], r2.IDs[1] = r2.IDs[1], r2.IDs[0]
	if err := r2.Validate(); !errors.Is(err, ErrFormat) {
		t.Errorf("unsorted: %v", err)
	}
	if err := NewRefList(crypt.BlockID{}, nil).Validate(); !errors.Is(err, ErrFormat) {
		t.Errorf("no snapshot: %v", err)
	}
}

func FuzzUnmarshal(f *testing.F) {
	tb, _ := Marshal(sampleTree())
	f.Add(tb)
	s := NewSnapshot()
	s.Paths, s.Root = [][]byte{[]byte("/")}, bid(1)
	sb, _ := Marshal(s)
	f.Add(sb)
	f.Fuzz(func(t *testing.T, b []byte) {
		// Anything accepted must re-encode to the identical bytes (canonical form).
		if tr, err := UnmarshalTree(b); err == nil {
			if out, err := Marshal(tr); err != nil || !bytes.Equal(out, b) {
				t.Fatalf("tree accepted non-canonical input (%v)", err)
			}
		}
		if sn, err := UnmarshalSnapshot(b); err == nil {
			if _, err := Marshal(sn); err != nil {
				t.Fatal(err)
			}
		}
		_, _ = UnmarshalConfig(b)
		_, _ = UnmarshalRefList(b)
	})
}
