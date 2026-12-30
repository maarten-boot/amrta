// SPDX-License-Identifier: MIT

package format

import (
	"bytes"
	"fmt"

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

// RefList lists every block a snapshot references (chunks and meta
// objects). Sent in plain to the server for garbage collection (S-8.5).
type RefList struct {
	T        Type            `cbor:"0,keyasint"`
	V        uint8           `cbor:"1,keyasint"`
	Snapshot crypt.BlockID   `cbor:"2,keyasint"`
	IDs      []crypt.BlockID `cbor:"3,keyasint"` // strictly sorted
}

func (*RefList) header() (Type, uint8) { return TypeRefList, Version }

// NewRefList returns a RefList for snapshot with ids, sorted and deduplicated.
func NewRefList(snapshot crypt.BlockID, ids []crypt.BlockID) *RefList {
	s := append([]crypt.BlockID(nil), ids...)
	sortIDs(s)
	out := s[:0]
	for i, id := range s {
		if i == 0 || id != s[i-1] {
			out = append(out, id)
		}
	}
	return &RefList{T: TypeRefList, V: Version, Snapshot: snapshot, IDs: out}
}

// Validate checks r.
func (r *RefList) Validate() error {
	if err := checkHeader(r, r.T, r.V); err != nil {
		return err
	}
	if r.Snapshot == (crypt.BlockID{}) {
		return fmt.Errorf("%w: reflist without snapshot", ErrFormat)
	}
	for i := 1; i < len(r.IDs); i++ {
		if bytes.Compare(r.IDs[i-1][:], r.IDs[i][:]) >= 0 {
			return fmt.Errorf("%w: reflist IDs not strictly sorted", ErrFormat)
		}
	}
	return nil
}

// UnmarshalRefList decodes and validates a RefList.
func UnmarshalRefList(b []byte) (*RefList, error) {
	var r RefList
	if err := unmarshal(b, &r); err != nil {
		return nil, err
	}
	return &r, nil
}
