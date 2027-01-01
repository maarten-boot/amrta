// SPDX-License-Identifier: MIT

// Package restore reads snapshots back: full restore to a directory and
// verification without writing (S-9, S-4.7, S-10.2, ADR-0007 R-1..R-3).
// Every chunk and every file is checked against its content key.
package restore

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/format"
	"github.com/maarten-boot/amrta/internal/match"
	"github.com/maarten-boot/amrta/internal/object"
	"github.com/maarten-boot/amrta/internal/pack"
)

// ErrIntegrity marks data that does not match its content key (S-4.7).
var ErrIntegrity = errors.New("restore: integrity check failed")

// ErrExists is an entry error: the target already holds something at the
// entry's place and the policy keeps it. The entry error names the
// snapshot path only.
var ErrExists = errors.New("exists in target")

// Source reads stored blocks: the local repository now, the server in M4.
type Source interface {
	Get(id crypt.BlockID) ([]byte, pack.Type, error)
}

// Options configure Restore and Verify.
type Options struct {
	Keys        *crypt.Keys
	GroupSecret []byte // for shared chunks with group 0 (ADR-0004 A-3)

	// Existing says what happens to entries already in the target (S-9.5).
	Existing Existing
	// Include selects entries by snapshot path (S-9.2); empty = all. A dir
	// that matches selects everything below it. Exclude leaves entries and
	// their subtrees out. Both use the match syntax (ADR-0007 R-2).
	Include, Exclude match.Set
	// DryRun walks and reports actions without writing or fetching data.
	DryRun bool
	// NumericOwner sets owners from the recorded uid/gid only; otherwise a
	// recorded name that exists on this host wins (ADR-0007 R-1). Owners are
	// set only when running as root.
	NumericOwner bool
	// OnAction, when set, is called for every entry acted on (dry-run
	// listing, verbose output). Called from one goroutine.
	OnAction func(Action)
	// Workers decrypt, check and write chunks in parallel (default
	// GOMAXPROCS); blocks are fetched in batches in storage order (R-4).
	Workers int

	// Subset is for Verify: check only chunks whose ID falls in this
	// percentage (1..99; 0 or ≥ 100 = all). Selection is by block ID, so
	// repeated runs check the same chunks and shared chunks are picked
	// once. Trees and metadata are always checked; the file key only for
	// files whose chunks were all selected (S-10.2).
	Subset int
}

// selected reports whether chunk id is in the verify subset.
func (o *Options) selected(id crypt.BlockID) bool {
	if o.Subset <= 0 || o.Subset >= 100 {
		return true
	}
	return binary.BigEndian.Uint64(id[:8])%100 < uint64(o.Subset)
}

// EntryError is one entry that failed.
type EntryError struct {
	Path string
	Err  error
}

func (e EntryError) Error() string { return e.Path + ": " + e.Err.Error() }

// Result of Restore or Verify.
type Result struct {
	Files, Dirs, Other, Skipped uint64
	Linked                      uint64 // hardlinks made
	Bytes                       uint64
	Errors                      []EntryError // entries not restored (exit 1)
	Warnings                    []EntryError // restored with something missing: owner, xattrs, devices (exit 1)
}

// Existing is the policy for entries already present in the target.
type Existing uint8

// Existing policies (S-9.5).
const (
	Refuse    Existing = iota // report an error for existing non-dirs; enter existing dirs unchanged (default)
	Overwrite                 // replace (a dir is never replaced by a non-dir)
	Skip                      // keep what is there
	Changed                   // replace unless type, size and mtime match
)

// ParseExisting maps a CLI word to a policy.
func ParseExisting(s string) (Existing, error) {
	switch s {
	case "", "refuse":
		return Refuse, nil
	case "overwrite":
		return Overwrite, nil
	case "skip":
		return Skip, nil
	case "changed":
		return Changed, nil
	}
	return Refuse, fmt.Errorf("restore: existing policy %q: want refuse, overwrite, skip or changed", s)
}

// Op names what restore does with an entry.
type Op string

// Actions reported through Options.OnAction.
const (
	OpCreate    Op = "create"
	OpOverwrite Op = "overwrite"
	OpSkip      Op = "skip"   // exists, kept (Skip/Changed)
	OpLink      Op = "link"   // hardlink to an entry restored earlier
	OpIgnore    Op = "ignore" // cannot be restored here: socket, device without root
)

// Action is one entry restore acts on.
type Action struct {
	Op   Op
	Path string // path in the snapshot
	Type format.EntryType
	Size uint64
}

// LoadSnapshot reads and decodes a snapshot object.
func LoadSnapshot(src Source, k *crypt.Keys, id crypt.BlockID) (*format.Snapshot, error) {
	b, err := loadMeta(src, k, id)
	if err != nil {
		return nil, err
	}
	return format.UnmarshalSnapshot(b)
}

// LoadTree reads and decodes a tree object.
func LoadTree(src Source, k *crypt.Keys, id crypt.BlockID) (*format.Tree, error) {
	b, err := loadMeta(src, k, id)
	if err != nil {
		return nil, err
	}
	return format.UnmarshalTree(b)
}

func loadMeta(src Source, k *crypt.Keys, id crypt.BlockID) ([]byte, error) {
	blob, t, err := src.Get(id)
	if err != nil {
		return nil, err
	}
	if t != pack.TypeMeta {
		return nil, fmt.Errorf("%w: block %s is type %d, want meta", ErrIntegrity, id, t)
	}
	return object.OpenMeta(k, id, blob)
}
