// SPDX-License-Identifier: MIT

package format

import (
	"bytes"
	"fmt"

	"lukechampine.com/blake3"

	"github.com/maarten-boot/amrta/internal/crypt"
)

// Stats summarise a backup run.
type Stats struct {
	Files     uint64 `cbor:"1,keyasint"`
	Dirs      uint64 `cbor:"2,keyasint"`
	Bytes     uint64 `cbor:"3,keyasint"` // logical bytes seen
	NewChunks uint64 `cbor:"4,keyasint"`
	NewBytes  uint64 `cbor:"5,keyasint"` // envelope bytes uploaded
	Errors    uint64 `cbor:"6,keyasint"` // unreadable entries (exit code 1, S-1.11)
}

// Snapshot is one backup run of one client (encrypted as meta, S-4.4).
type Snapshot struct {
	T        Type          `cbor:"0,keyasint"`
	V        uint8         `cbor:"1,keyasint"`
	Hostname string        `cbor:"2,keyasint"`
	Paths    [][]byte      `cbor:"3,keyasint"` // start points, absolute
	TimeNs   int64         `cbor:"4,keyasint"` // start time, Unix ns
	EndNs    int64         `cbor:"5,keyasint"`
	Root     crypt.BlockID `cbor:"6,keyasint"` // meta ID of the root tree
	Parent   crypt.BlockID `cbor:"7,keyasint,omitzero"`
	Tags     []string      `cbor:"8,keyasint,omitempty"`
	Program  string        `cbor:"9,keyasint"` // amrta version that wrote it
	Stats    Stats         `cbor:"10,keyasint"`
}

func (*Snapshot) header() (Type, uint8) { return TypeSnapshot, Version }

// NewSnapshot returns a Snapshot with header fields set.
func NewSnapshot() *Snapshot { return &Snapshot{T: TypeSnapshot, V: Version} }

// Validate checks s.
func (s *Snapshot) Validate() error {
	if err := checkHeader(s, s.T, s.V); err != nil {
		return err
	}
	if s.Root == (crypt.BlockID{}) {
		return fmt.Errorf("%w: snapshot without root", ErrFormat)
	}
	if len(s.Paths) == 0 {
		return fmt.Errorf("%w: snapshot without paths", ErrFormat)
	}
	for _, p := range s.Paths {
		if len(p) == 0 || p[0] != '/' || bytes.IndexByte(p, 0) >= 0 {
			return fmt.Errorf("%w: path %q not absolute", ErrFormat, p)
		}
	}
	if s.EndNs != 0 && s.EndNs < s.TimeNs {
		return fmt.Errorf("%w: end before start", ErrFormat)
	}
	return nil
}

// UnmarshalSnapshot decodes and validates a Snapshot.
func UnmarshalSnapshot(b []byte) (*Snapshot, error) {
	var s Snapshot
	if err := unmarshal(b, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// MaxRefPartIDs bounds the IDs of one RefPart (ADR-0008 D-1): ≈ 8.5 MiB
// encoded, well below pack.MaxBlob. Writers fill parts up to it.
const MaxRefPartIDs = 1 << 18

// RefPart is one slice of a snapshot's referenced block IDs (ADR-0008 D-1),
// plain on the server like the RefList that lists it.
type RefPart struct {
	T        Type            `cbor:"0,keyasint"`
	V        uint8           `cbor:"1,keyasint"`
	Snapshot crypt.BlockID   `cbor:"2,keyasint"`
	IDs      []crypt.BlockID `cbor:"3,keyasint"` // strictly sorted, 1 … MaxRefPartIDs
}

func (*RefPart) header() (Type, uint8) { return TypeRefPart, 1 }

// NewRefPart returns a part of snapshot holding ids, which must be strictly
// sorted (Validate checks). ids is used, not copied.
func NewRefPart(snapshot crypt.BlockID, ids []crypt.BlockID) *RefPart {
	return &RefPart{T: TypeRefPart, V: 1, Snapshot: snapshot, IDs: ids}
}

// Validate checks p.
func (p *RefPart) Validate() error {
	if err := checkHeader(p, p.T, p.V); err != nil {
		return err
	}
	if p.Snapshot == (crypt.BlockID{}) {
		return fmt.Errorf("%w: refpart without snapshot", ErrFormat)
	}
	if len(p.IDs) == 0 || len(p.IDs) > MaxRefPartIDs {
		return fmt.Errorf("%w: refpart with %d IDs", ErrFormat, len(p.IDs))
	}
	return sortedIDs(p.IDs, "refpart")
}

// UnmarshalRefPart decodes and validates a RefPart.
func UnmarshalRefPart(b []byte) (*RefPart, error) {
	var p RefPart
	if err := unmarshal(b, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func sortedIDs(ids []crypt.BlockID, what string) error {
	for i := 1; i < len(ids); i++ {
		if bytes.Compare(ids[i-1][:], ids[i][:]) >= 0 {
			return fmt.Errorf("%w: %s IDs not strictly sorted", ErrFormat, what)
		}
	}
	return nil
}

// RefList lists every block a snapshot references (chunks and meta
// objects), sent in plain to the server for garbage collection (S-8.5).
// Version 2 (ADR-0008 D-1) names RefParts in ascending ID order; their
// union is the strictly sorted, deduplicated ID set. Version 1 held the IDs
// inline: UnmarshalRefList still reads it into Inline, and such a RefList
// cannot be marshaled again.
type RefList struct {
	T        Type            `cbor:"0,keyasint"`
	V        uint8           `cbor:"1,keyasint"`
	Snapshot crypt.BlockID   `cbor:"2,keyasint"`
	Parts    []crypt.BlockID `cbor:"3,keyasint"` // plain IDs of the RefParts, in ID order
	Count    uint64          `cbor:"4,keyasint"` // IDs over all parts
	Inline   []crypt.BlockID `cbor:"-"`          // version 1 only
}

// RefListVersion is the RefList version written by this code.
const RefListVersion = 2

func (*RefList) header() (Type, uint8) { return TypeRefList, RefListVersion }

// NewRefList returns a version 2 RefList of snapshot over parts holding
// count IDs in all.
func NewRefList(snapshot crypt.BlockID, parts []crypt.BlockID, count uint64) *RefList {
	return &RefList{T: TypeRefList, V: RefListVersion, Snapshot: snapshot, Parts: parts, Count: count}
}

// Validate checks r (version 2 only).
func (r *RefList) Validate() error {
	if err := checkHeader(r, r.T, r.V); err != nil {
		return err
	}
	if r.Snapshot == (crypt.BlockID{}) {
		return fmt.Errorf("%w: reflist without snapshot", ErrFormat)
	}
	n := uint64(len(r.Parts))
	if n == 0 || r.Count < n || r.Count > n*MaxRefPartIDs {
		return fmt.Errorf("%w: reflist with %d parts and %d IDs", ErrFormat, n, r.Count)
	}
	for _, p := range r.Parts {
		if p == (crypt.BlockID{}) {
			return fmt.Errorf("%w: reflist with zero part ID", ErrFormat)
		}
	}
	return nil
}

// refListV1 is the version 1 layout: IDs inline.
type refListV1 struct {
	T        Type            `cbor:"0,keyasint"`
	V        uint8           `cbor:"1,keyasint"`
	Snapshot crypt.BlockID   `cbor:"2,keyasint"`
	IDs      []crypt.BlockID `cbor:"3,keyasint"`
}

func (*refListV1) header() (Type, uint8) { return TypeRefList, 1 }

func (r *refListV1) Validate() error {
	if err := checkHeader(r, r.T, r.V); err != nil {
		return err
	}
	if r.Snapshot == (crypt.BlockID{}) {
		return fmt.Errorf("%w: reflist without snapshot", ErrFormat)
	}
	return sortedIDs(r.IDs, "reflist")
}

// UnmarshalRefList decodes and validates a RefList of version 2, or of
// version 1 into Inline.
func UnmarshalRefList(b []byte) (*RefList, error) {
	t, v, err := PeekType(b)
	if err != nil {
		return nil, err
	}
	if t == TypeRefList && v == 1 {
		var old refListV1
		if err := unmarshal(b, &old); err != nil {
			return nil, err
		}
		return &RefList{T: TypeRefList, V: 1, Snapshot: old.Snapshot, Count: uint64(len(old.IDs)), Inline: old.IDs}, nil
	}
	var r RefList
	if err := unmarshal(b, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// WalkRefList calls fn with the IDs of r in ascending order, one part at a
// time: Inline for version 1, else each part fetched by get. It checks that
// every part is the object its ID names, belongs to r's snapshot, follows
// the previous part in ID order, and that the count matches. fn must not
// keep the slice.
func WalkRefList(r *RefList, get func(id crypt.BlockID) ([]byte, error), fn func(ids []crypt.BlockID) error) error {
	if r.V == 1 {
		return fn(r.Inline)
	}
	var last crypt.BlockID
	var n uint64
	for i, pid := range r.Parts {
		b, err := get(pid)
		if err != nil {
			return fmt.Errorf("reflist part %d: %w", i, err)
		}
		if blake3.Sum256(b) != pid {
			return fmt.Errorf("%w: reflist part %d does not match its ID", ErrFormat, i)
		}
		p, err := UnmarshalRefPart(b)
		if err != nil {
			return fmt.Errorf("reflist part %d: %w", i, err)
		}
		if p.Snapshot != r.Snapshot {
			return fmt.Errorf("%w: reflist part %d belongs to another snapshot", ErrFormat, i)
		}
		if i > 0 && bytes.Compare(last[:], p.IDs[0][:]) >= 0 {
			return fmt.Errorf("%w: reflist part %d out of ID order", ErrFormat, i)
		}
		last = p.IDs[len(p.IDs)-1]
		n += uint64(len(p.IDs))
		if err := fn(p.IDs); err != nil {
			return err
		}
	}
	if n != r.Count {
		return fmt.Errorf("%w: reflist count %d, parts hold %d", ErrFormat, r.Count, n)
	}
	return nil
}
