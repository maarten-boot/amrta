// SPDX-License-Identifier: MIT

// Package index maps block IDs to pack locations and keeps the pack table and
// snapshot refs (ADR-0006 P-6, ADR-0001). Store is the interface; Open returns
// the Pebble implementation.
package index

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"

	"github.com/cockroachdb/pebble/v2"
	"github.com/cockroachdb/pebble/v2/bloom"

	"github.com/maarten-boot/amrta/internal/pack"
)

// Key prefixes and value sizes. Stored on disk: never change.
const (
	prefixBlock    = 'b'
	prefixPack     = 'p'
	prefixSnapshot = 'r'
	prefixMeta     = 'm'
	locSize        = 13
	packInfoSize   = 32 + 8 + 1 + 4 + 8
	// FormatVersion of the index layout.
	FormatVersion = 1
	// ClientIDSize is the size of a client ID in snapshot refs.
	ClientIDSize = 16
)

var (
	metaVersion  = []byte{prefixMeta, 'v'}
	metaNextPack = []byte{prefixMeta, 'n'}
)

// Errors.
var (
	ErrFormat  = errors.New("index: invalid data")
	ErrVersion = errors.New("index: unsupported index format version")
)

// Loc is where a block lives.
type Loc struct {
	Pack   uint32
	Offset uint32
	Length uint32
	Type   pack.Type
}

func (l Loc) bytes() []byte {
	var b [locSize]byte
	binary.BigEndian.PutUint32(b[0:], l.Pack)
	binary.BigEndian.PutUint32(b[4:], l.Offset)
	binary.BigEndian.PutUint32(b[8:], l.Length)
	b[12] = byte(l.Type)
	return b[:]
}

func parseLoc(b []byte) (Loc, error) {
	if len(b) != locSize || !pack.Type(b[12]).Valid() {
		return Loc{}, fmt.Errorf("%w: block value % x", ErrFormat, b)
	}
	return Loc{
		Pack:   binary.BigEndian.Uint32(b[0:]),
		Offset: binary.BigEndian.Uint32(b[4:]),
		Length: binary.BigEndian.Uint32(b[8:]),
		Type:   pack.Type(b[12]),
	}, nil
}

// Entry returns the pack.Entry for block id at l.
func (l Loc) Entry(id pack.ID) pack.Entry {
	return pack.Entry{ID: id, Type: l.Type, Offset: l.Offset, Length: l.Length}
}

// PackInfo describes one sealed pack.
type PackInfo struct {
	Num       uint32
	Name      [32]byte // BLAKE3-256 of the file
	Size      uint64
	Kind      pack.Kind
	Count     uint32
	CreatedNs int64
}

func (p PackInfo) bytes() []byte {
	b := make([]byte, packInfoSize)
	copy(b, p.Name[:])
	binary.BigEndian.PutUint64(b[32:], p.Size)
	b[40] = byte(p.Kind)
	binary.BigEndian.PutUint32(b[41:], p.Count)
	binary.BigEndian.PutUint64(b[45:], uint64(p.CreatedNs)) //nolint:gosec // bit pattern round-trips
	return b
}

func parsePackInfo(num uint32, b []byte) (PackInfo, error) {
	if len(b) != packInfoSize || (pack.Kind(b[40]) != pack.KindData && pack.Kind(b[40]) != pack.KindMeta) {
		return PackInfo{}, fmt.Errorf("%w: pack %d value", ErrFormat, num)
	}
	return PackInfo{
		Num:       num,
		Name:      [32]byte(b[:32]),
		Size:      binary.BigEndian.Uint64(b[32:]),
		Kind:      pack.Kind(b[40]),
		Count:     binary.BigEndian.Uint32(b[41:]),
		CreatedNs: int64(binary.BigEndian.Uint64(b[45:])), //nolint:gosec // bit pattern round-trips
	}, nil
}

// SnapshotRef lists one snapshot of a client and the RefList (plain object)
// naming every block it uses (S-8.5).
type SnapshotRef struct {
	Client  [ClientIDSize]byte
	TimeNs  int64
	ID      [32]byte
	RefList [32]byte
}

func (r SnapshotRef) key() []byte {
	k := make([]byte, 0, 1+ClientIDSize+8+32)
	k = append(k, prefixSnapshot)
	k = append(k, r.Client[:]...)
	k = binary.BigEndian.AppendUint64(k, uint64(r.TimeNs)) //nolint:gosec // times are positive
	return append(k, r.ID[:]...)
}

// Store is the index interface (S-6.2). Implementations are safe for
// concurrent use.
type Store interface {
	// Get returns the location of id; ok is false if absent.
	Get(id pack.ID) (loc Loc, ok bool, err error)
	// Missing returns the IDs of ids that are not in the index, in input order.
	Missing(ids []pack.ID) ([]pack.ID, error)
	// NextPackNum reserves a pack number. Numbers are persisted by Commit.
	NextPackNum() uint32
	// Commit atomically and durably records a sealed pack and its entries.
	Commit(p PackInfo, entries []pack.Entry) error
	// Packs calls fn for every pack in number order.
	Packs(fn func(PackInfo) error) error
	// Blocks calls fn for every block in ID order.
	Blocks(fn func(pack.ID, Loc) error) error
	// AddSnapshot records a snapshot ref durably.
	AddSnapshot(r SnapshotRef) error
	// Snapshots lists the refs of one client (all clients if client is nil), oldest first.
	Snapshots(client *[ClientIDSize]byte) ([]SnapshotRef, error)
	// Close closes the store.
	Close() error
}

// Options configure Open.
type Options struct {
	ReadOnly  bool
	CacheSize int64 // bytes; default 64 MiB
}

type pebbleStore struct {
	db       *pebble.DB
	cache    *pebble.Cache
	ro       bool
	nextPack counter
}

// Open opens (creating unless read-only) the Pebble index in dir.
func Open(dir string, o Options) (Store, error) {
	cacheSize := o.CacheSize
	if cacheSize <= 0 {
		cacheSize = 64 << 20
	}
	cache := pebble.NewCache(cacheSize)
	po := &pebble.Options{Cache: cache, ReadOnly: o.ReadOnly, Logger: quietLogger{}}
	po.Levels[0].FilterPolicy = bloom.FilterPolicy(10)
	po.Levels[0].FilterType = pebble.TableFilter
	for i := 1; i < len(po.Levels); i++ {
		po.Levels[i] = po.Levels[0]
	}
	if o.ReadOnly {
		po.ErrorIfNotExists = true
	}
	db, err := pebble.Open(dir, po)
	if err != nil {
		cache.Unref()
		return nil, fmt.Errorf("index: open %s: %w", dir, err)
	}
	s := &pebbleStore{db: db, cache: cache, ro: o.ReadOnly}
	if err := s.init(); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func (s *pebbleStore) init() error {
	v, ok, err := s.get(metaVersion)
	if err != nil {
		return err
	}
	switch {
	case !ok && s.ro:
		return fmt.Errorf("%w: missing version", ErrFormat)
	case !ok:
		if err := s.db.Set(metaVersion, []byte{FormatVersion}, pebble.Sync); err != nil {
			return fmt.Errorf("index: %w", err)
		}
	case len(v) != 1 || v[0] != FormatVersion:
		return fmt.Errorf("%w: % x", ErrVersion, v)
	}
	n, ok, err := s.get(metaNextPack)
	if err != nil {
		return err
	}
	next := uint32(1)
	if ok {
		if len(n) != 4 {
			return fmt.Errorf("%w: next pack value", ErrFormat)
		}
		next = binary.BigEndian.Uint32(n)
	}
	s.nextPack.set(next)
	return nil
}

func (s *pebbleStore) get(k []byte) ([]byte, bool, error) {
	v, c, err := s.db.Get(k)
	if errors.Is(err, pebble.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("index: get: %w", err)
	}
	out := bytes.Clone(v)
	_ = c.Close()
	return out, true, nil
}

func blockKey(id pack.ID) []byte {
	k := make([]byte, 33)
	k[0] = prefixBlock
	copy(k[1:], id[:])
	return k
}

func packKey(num uint32) []byte {
	k := make([]byte, 5)
	k[0] = prefixPack
	binary.BigEndian.PutUint32(k[1:], num)
	return k
}

func (s *pebbleStore) Get(id pack.ID) (Loc, bool, error) {
	v, ok, err := s.get(blockKey(id))
	if err != nil || !ok {
		return Loc{}, false, err
	}
	l, err := parseLoc(v)
	return l, err == nil, err
}

func (s *pebbleStore) Missing(ids []pack.ID) ([]pack.ID, error) {
	var out []pack.ID
	for _, id := range ids {
		_, ok, err := s.get(blockKey(id))
		if err != nil {
			return nil, err
		}
		if !ok {
			out = append(out, id)
		}
	}
	return out, nil
}

func (s *pebbleStore) NextPackNum() uint32 { return s.nextPack.take() }

func (s *pebbleStore) Commit(p PackInfo, entries []pack.Entry) error {
	if p.Num == 0 {
		return fmt.Errorf("%w: pack number 0", ErrFormat)
	}
	b := s.db.NewBatch()
	defer func() { _ = b.Close() }()
	for _, e := range entries {
		l := Loc{Pack: p.Num, Offset: e.Offset, Length: e.Length, Type: e.Type}
		if err := b.Set(blockKey(e.ID), l.bytes(), nil); err != nil {
			return fmt.Errorf("index: %w", err)
		}
	}
	if err := b.Set(packKey(p.Num), p.bytes(), nil); err != nil {
		return fmt.Errorf("index: %w", err)
	}
	next := s.nextPack.atLeast(p.Num + 1)
	if err := b.Set(metaNextPack, binary.BigEndian.AppendUint32(nil, next), nil); err != nil {
		return fmt.Errorf("index: %w", err)
	}
	if err := b.Commit(pebble.Sync); err != nil {
		return fmt.Errorf("index: commit: %w", err)
	}
	return nil
}

func (s *pebbleStore) scan(prefix byte, fn func(k, v []byte) error) error {
	it, err := s.db.NewIter(&pebble.IterOptions{LowerBound: []byte{prefix}, UpperBound: []byte{prefix + 1}})
	if err != nil {
		return fmt.Errorf("index: %w", err)
	}
	for ok := it.First(); ok; ok = it.Next() {
		if err := fn(it.Key(), it.Value()); err != nil {
			_ = it.Close()
			return err
		}
	}
	if err := it.Close(); err != nil {
		return fmt.Errorf("index: iterate: %w", err)
	}
	return nil
}

func (s *pebbleStore) Packs(fn func(PackInfo) error) error {
	return s.scan(prefixPack, func(k, v []byte) error {
		if len(k) != 5 {
			return fmt.Errorf("%w: pack key % x", ErrFormat, k)
		}
		p, err := parsePackInfo(binary.BigEndian.Uint32(k[1:]), v)
		if err != nil {
			return err
		}
		return fn(p)
	})
}

func (s *pebbleStore) Blocks(fn func(pack.ID, Loc) error) error {
	return s.scan(prefixBlock, func(k, v []byte) error {
		if len(k) != 33 {
			return fmt.Errorf("%w: block key % x", ErrFormat, k)
		}
		l, err := parseLoc(v)
		if err != nil {
			return err
		}
		return fn(pack.ID(k[1:]), l)
	})
}

func (s *pebbleStore) AddSnapshot(r SnapshotRef) error {
	if r.TimeNs < 0 {
		return fmt.Errorf("%w: negative snapshot time", ErrFormat)
	}
	if err := s.db.Set(r.key(), r.RefList[:], pebble.Sync); err != nil {
		return fmt.Errorf("index: %w", err)
	}
	return nil
}

func (s *pebbleStore) Snapshots(client *[ClientIDSize]byte) ([]SnapshotRef, error) {
	var out []SnapshotRef
	err := s.scan(prefixSnapshot, func(k, v []byte) error {
		if len(k) != 1+ClientIDSize+8+32 || len(v) != 32 {
			return fmt.Errorf("%w: snapshot key % x", ErrFormat, k)
		}
		r := SnapshotRef{
			Client:  [ClientIDSize]byte(k[1:17]),
			TimeNs:  int64(binary.BigEndian.Uint64(k[17:25])), //nolint:gosec // written from non-negative int64
			ID:      [32]byte(k[25:]),
			RefList: [32]byte(v),
		}
		if client == nil || r.Client == *client {
			out = append(out, r)
		}
		return nil
	})
	if client == nil {
		// Oldest first across clients.
		sortRefs(out)
	}
	return out, err
}

func (s *pebbleStore) Close() error {
	err := s.db.Close()
	s.cache.Unref()
	if err != nil {
		return fmt.Errorf("index: close: %w", err)
	}
	return nil
}

// quietLogger drops Pebble's info messages and sends errors to slog.
type quietLogger struct{}

func (quietLogger) Infof(string, ...any) {}
func (quietLogger) Errorf(format string, args ...any) {
	slog.Error("pebble: " + fmt.Sprintf(format, args...))
}

func (quietLogger) Fatalf(format string, args ...any) {
	panic("pebble: " + fmt.Sprintf(format, args...))
}
