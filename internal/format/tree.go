// SPDX-License-Identifier: MIT

package format

import (
	"bytes"
	"fmt"

	"github.com/maarten-boot/amrta/internal/classify"
	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/hash"
)

// EntryType is the kind of a directory entry. Stored: never renumber.
type EntryType uint8

// Entry types (S-1.4, S-1.7, S-1.9).
const (
	TypeFile    EntryType = 1
	TypeDir     EntryType = 2
	TypeSymlink EntryType = 3
	TypeChar    EntryType = 4
	TypeBlock   EntryType = 5
	TypeFIFO    EntryType = 6
	TypeSocket  EntryType = 7
)

func (t EntryType) String() string {
	names := [...]string{"", "file", "dir", "symlink", "char", "block", "fifo", "socket"}
	if t >= 1 && int(t) < len(names) {
		return names[t]
	}
	return fmt.Sprintf("unknown(%d)", uint8(t))
}

// ChunkRef points from file content to a stored chunk.
type ChunkRef struct {
	Key   hash.Key      `cbor:"1,keyasint"`           // plaintext identity (72 bytes)
	ID    crypt.BlockID `cbor:"2,keyasint"`           // stored envelope name
	Mode  crypt.Mode    `cbor:"3,keyasint"`           // full or shared
	Group uint32        `cbor:"4,keyasint,omitempty"` // shared group number; 0 = server-wide
}

// Extent is a byte range of a file.
type Extent struct {
	Off uint64 `cbor:"1,keyasint"`
	Len uint64 `cbor:"2,keyasint"`
}

// Xattr is one extended attribute (incl. POSIX ACLs and SELinux labels, S-1.5).
type Xattr struct {
	Name  []byte `cbor:"1,keyasint"`
	Value []byte `cbor:"2,keyasint"`
}

// Entry is one directory entry with its metadata.
type Entry struct {
	Name     []byte         `cbor:"1,keyasint"`
	Type     EntryType      `cbor:"2,keyasint"`
	Mode     uint32         `cbor:"3,keyasint"` // permission + setuid/setgid/sticky bits
	UID      uint32         `cbor:"4,keyasint"`
	GID      uint32         `cbor:"5,keyasint"`
	User     string         `cbor:"6,keyasint,omitempty"`
	Group    string         `cbor:"7,keyasint,omitempty"`
	MtimeNs  int64          `cbor:"8,keyasint"`
	CtimeNs  int64          `cbor:"9,keyasint,omitempty"`
	AtimeNs  int64          `cbor:"10,keyasint,omitempty"`
	Size     uint64         `cbor:"11,keyasint,omitempty"` // logical file size incl. holes
	Xattrs   []Xattr        `cbor:"12,keyasint,omitempty"` // sorted by name
	Target   []byte         `cbor:"13,keyasint,omitempty"` // symlink target
	Rdev     uint64         `cbor:"14,keyasint,omitempty"` // char/block device number
	Class    classify.Class `cbor:"15,keyasint,omitempty"` // file chunking class
	FileKey  hash.Key       `cbor:"16,keyasint,omitzero"`  // key of whole content (data only, holes excluded)
	Chunks   []ChunkRef     `cbor:"17,keyasint,omitempty"` // data regions in order
	Holes    []Extent       `cbor:"18,keyasint,omitempty"` // sparse holes, sorted, disjoint (S-1.8)
	Subtree  crypt.BlockID  `cbor:"19,keyasint,omitzero"`  // dir: meta block ID of child tree
	LinkID   uint64         `cbor:"20,keyasint,omitempty"` // hardlink group in this snapshot (S-1.6)
	LinkHead bool           `cbor:"21,keyasint,omitempty"` // this entry carries the group's content
}

// Tree is one directory: entries sorted by name (bytewise).
type Tree struct {
	T       Type    `cbor:"0,keyasint"`
	V       uint8   `cbor:"1,keyasint"`
	Entries []Entry `cbor:"2,keyasint"`
}

func (*Tree) header() (Type, uint8) { return TypeTree, Version }

// NewTree returns an empty tree.
func NewTree() *Tree { return &Tree{T: TypeTree, V: Version} }

// Validate checks t and all entries.
func (t *Tree) Validate() error {
	if err := checkHeader(t, t.T, t.V); err != nil {
		return err
	}
	for i := range t.Entries {
		e := &t.Entries[i]
		if err := e.Validate(); err != nil {
			return fmt.Errorf("entry %d %q: %w", i, e.Name, err)
		}
		if i > 0 && bytes.Compare(t.Entries[i-1].Name, e.Name) >= 0 {
			return fmt.Errorf("%w: entries not strictly sorted at %q", ErrFormat, e.Name)
		}
	}
	return nil
}

func validName(n []byte) bool {
	return len(n) > 0 && len(n) <= 255 && !bytes.ContainsAny(n, "/\x00") &&
		!bytes.Equal(n, []byte(".")) && !bytes.Equal(n, []byte(".."))
}

// Validate checks e's fields for consistency.
func (e *Entry) Validate() error {
	if !validName(e.Name) {
		return fmt.Errorf("%w: invalid name", ErrFormat)
	}
	for i, x := range e.Xattrs {
		if len(x.Name) == 0 || (i > 0 && bytes.Compare(e.Xattrs[i-1].Name, x.Name) >= 0) {
			return fmt.Errorf("%w: xattrs empty or not strictly sorted", ErrFormat)
		}
	}
	isFile := e.Type == TypeFile
	if !isFile && (len(e.Chunks) > 0 || len(e.Holes) > 0 || e.Class != classify.Invalid || !e.FileKey.IsZero()) {
		return fmt.Errorf("%w: content fields on %v", ErrFormat, e.Type)
	}
	if e.Type != TypeDir && e.Subtree != (crypt.BlockID{}) {
		return fmt.Errorf("%w: subtree on %v", ErrFormat, e.Type)
	}
	if e.Type != TypeSymlink && len(e.Target) > 0 {
		return fmt.Errorf("%w: target on %v", ErrFormat, e.Type)
	}
	if e.Type != TypeChar && e.Type != TypeBlock && e.Rdev != 0 {
		return fmt.Errorf("%w: rdev on %v", ErrFormat, e.Type)
	}
	if e.LinkHead && e.LinkID == 0 {
		return fmt.Errorf("%w: link head without link ID", ErrFormat)
	}
	switch e.Type {
	case TypeFile:
		return e.validateFile()
	case TypeDir:
		if e.Subtree == (crypt.BlockID{}) {
			return fmt.Errorf("%w: dir without subtree", ErrFormat)
		}
	case TypeSymlink:
		if len(e.Target) == 0 {
			return fmt.Errorf("%w: symlink without target", ErrFormat)
		}
	case TypeChar, TypeBlock, TypeFIFO, TypeSocket:
	default:
		return fmt.Errorf("%w: entry type %d", ErrFormat, e.Type)
	}
	if e.Size != 0 {
		return fmt.Errorf("%w: size on %v", ErrFormat, e.Type)
	}
	return nil
}

func (e *Entry) validateFile() error {
	// A hardlink member that is not the head carries no content of its own.
	if e.LinkID != 0 && !e.LinkHead {
		if len(e.Chunks) > 0 || len(e.Holes) > 0 || !e.FileKey.IsZero() {
			return fmt.Errorf("%w: hardlink member with content", ErrFormat)
		}
		return nil
	}
	if e.Class < classify.Default || e.Class > classify.Fixed {
		return fmt.Errorf("%w: file class %v", ErrFormat, e.Class)
	}
	var data, holes, end uint64
	for _, h := range e.Holes {
		if h.Len == 0 || h.Off < end || h.Off+h.Len < h.Off || h.Off+h.Len > e.Size {
			return fmt.Errorf("%w: holes overlap, unsorted or beyond size", ErrFormat)
		}
		end = h.Off + h.Len
		holes += h.Len
	}
	for _, c := range e.Chunks {
		if c.Key.Len == 0 || (c.Mode != crypt.Full && c.Mode != crypt.Shared) || (c.Mode == crypt.Full && c.Group != 0) {
			return fmt.Errorf("%w: bad chunk ref", ErrFormat)
		}
		data += c.Key.Len
	}
	if data+holes != e.Size || e.FileKey.Len != data {
		return fmt.Errorf("%w: sizes: chunks %d + holes %d != size %d (file key len %d)", ErrFormat, data, holes, e.Size, e.FileKey.Len)
	}
	if data > 0 && (e.FileKey.SHA256 == [hash.SHA256Size]byte{} || e.FileKey.BLAKE3 == [hash.BLAKE3Size]byte{}) {
		return fmt.Errorf("%w: missing file key", ErrFormat)
	}
	return nil
}

// UnmarshalTree decodes and validates a Tree.
func UnmarshalTree(b []byte) (*Tree, error) {
	var t Tree
	if err := unmarshal(b, &t); err != nil {
		return nil, err
	}
	return &t, nil
}
