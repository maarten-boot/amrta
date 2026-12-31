// SPDX-License-Identifier: MIT

// Package pack reads and writes pack files (ADR-0006 P-2): a header, then
// self-describing records (ID, type, length, BLAKE3-128 checksum, blob), then a
// trailer. The layout is frozen repository format (golden test, Formats.md).
package pack

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"lukechampine.com/blake3"

	"github.com/maarten-boot/amrta/internal/crypt"
)

// Layout constants. Stored on disk: never change.
const (
	Version          = 1
	HeaderSize       = 8
	RecordHeaderSize = 32 + 1 + 4 + ChecksumSize // id, type, length, checksum
	TrailerSize      = 8
	ChecksumSize     = 16
	// MaxBlob bounds one record's blob: largest chunk plus envelope overhead,
	// with room to spare.
	MaxBlob = 64<<20 + 4096
	// MaxSize bounds a whole pack (offsets are u32; kept well below 4 GiB).
	MaxSize = 1 << 30
	// TargetSize is when a writer should be sealed (S-6.3).
	TargetSize = 64 << 20
)

var (
	headerMagic  = [4]byte{'A', 'M', 'P', 'K'}
	trailerMagic = [4]byte{'A', 'M', 'P', 'E'}
)

// Errors.
var (
	ErrFormat   = errors.New("pack: invalid format")
	ErrChecksum = errors.New("pack: record checksum mismatch")
	ErrID       = errors.New("pack: record ID mismatch")
	ErrFull     = errors.New("pack: size limit reached")
)

// ID names a record: a block ID.
type ID = crypt.BlockID

// Kind says what a pack holds (ADR-0006 P-3).
type Kind uint8

// Kinds. Stored on disk: never renumber.
const (
	KindData Kind = 1 // chunk envelopes
	KindMeta Kind = 2 // meta envelopes and plain objects
)

// Type says what a record's blob is.
type Type uint8

// Record types. Stored on disk: never renumber.
const (
	TypeChunk Type = 1 // chunk envelope (full or shared mode)
	TypeMeta  Type = 2 // meta envelope (tree, snapshot)
	TypePlain Type = 3 // plain object (repo config copy, RefList)
)

// Valid reports whether t is a known record type.
func (t Type) Valid() bool { return t >= TypeChunk && t <= TypePlain }

// Kind returns the pack kind a record of type t belongs in.
func (t Type) Kind() Kind {
	if t == TypeChunk {
		return KindData
	}
	return KindMeta
}

// Entry locates one record inside a pack.
type Entry struct {
	ID     ID
	Type   Type
	Offset uint32 // start of the record header
	Length uint32 // blob length
}

// Checksum returns the record checksum: the first 16 bytes of
// BLAKE3-256(id ‖ type ‖ length BE ‖ blob).
func Checksum(id ID, t Type, blob []byte) [ChecksumSize]byte {
	h := blake3.New(32, nil)
	var hdr [37]byte
	copy(hdr[:32], id[:])
	hdr[32] = byte(t)
	binary.BigEndian.PutUint32(hdr[33:], uint32(len(blob))) //nolint:gosec // len checked ≤ MaxBlob by callers
	_, _ = h.Write(hdr[:])
	_, _ = h.Write(blob)
	var sum [ChecksumSize]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

func header(k Kind) [HeaderSize]byte {
	return [HeaderSize]byte{headerMagic[0], headerMagic[1], headerMagic[2], headerMagic[3], Version, byte(k), 0, 0}
}

// ParseHeader validates a pack header and returns its kind.
func ParseHeader(b []byte) (Kind, error) {
	if len(b) < HeaderSize || [4]byte(b[:4]) != headerMagic || b[4] != Version || b[6] != 0 || b[7] != 0 {
		return 0, fmt.Errorf("%w: bad pack header", ErrFormat)
	}
	k := Kind(b[5])
	if k != KindData && k != KindMeta {
		return 0, fmt.Errorf("%w: pack kind %d", ErrFormat, b[5])
	}
	return k, nil
}

// Writer appends records to a pack. It also hashes everything written, so the
// caller can name the sealed pack by content (ADR-0006 P-4).
type Writer struct {
	w       *bufio.Writer
	h       *blake3.Hasher
	kind    Kind
	size    int64
	entries []Entry
	closed  bool
	err     error
}

// NewWriter writes a pack header of kind k to w.
func NewWriter(w io.Writer, k Kind) (*Writer, error) {
	return newWriter(w, k, true)
}

// NewUnhashedWriter is NewWriter without computing the pack name: Close
// returns a zero name and the caller hashes the bytes itself (the repository
// hashes off its lock, in the goroutine that writes the file).
func NewUnhashedWriter(w io.Writer, k Kind) (*Writer, error) {
	return newWriter(w, k, false)
}

func newWriter(w io.Writer, k Kind, hashed bool) (*Writer, error) {
	if k != KindData && k != KindMeta {
		return nil, fmt.Errorf("%w: pack kind %d", ErrFormat, k)
	}
	pw := &Writer{kind: k}
	if hashed {
		pw.h = blake3.New(32, nil)
		w = io.MultiWriter(w, pw.h)
	}
	pw.w = bufio.NewWriterSize(w, 1<<20)
	hb := header(k)
	pw.write(hb[:])
	return pw, pw.err
}

func (pw *Writer) write(b []byte) {
	if pw.err != nil {
		return
	}
	n, err := pw.w.Write(b)
	pw.size += int64(n)
	pw.err = err
}

// Kind returns the pack kind.
func (pw *Writer) Kind() Kind { return pw.kind }

// Size returns the bytes written so far, including the header.
func (pw *Writer) Size() int64 { return pw.size }

// Len returns the number of records written.
func (pw *Writer) Len() int { return len(pw.entries) }

// Entries returns the records written so far. Do not modify.
func (pw *Writer) Entries() []Entry { return pw.entries }

// Add appends one record and returns its location.
func (pw *Writer) Add(id ID, t Type, blob []byte) (Entry, error) {
	switch {
	case pw.err != nil:
		return Entry{}, pw.err
	case pw.closed:
		return Entry{}, fmt.Errorf("%w: writer closed", ErrFormat)
	case !t.Valid() || t.Kind() != pw.kind:
		return Entry{}, fmt.Errorf("%w: record type %d in %d pack", ErrFormat, t, pw.kind)
	case len(blob) > MaxBlob:
		return Entry{}, fmt.Errorf("%w: blob %d bytes", ErrFull, len(blob))
	case pw.size+RecordHeaderSize+int64(len(blob))+TrailerSize > MaxSize:
		return Entry{}, ErrFull
	}
	e := Entry{ID: id, Type: t, Offset: uint32(pw.size), Length: uint32(len(blob))} //nolint:gosec // bounded by MaxSize, MaxBlob
	var rh [RecordHeaderSize]byte
	putRecordHeader(rh[:], e, Checksum(id, t, blob))
	pw.write(rh[:])
	pw.write(blob)
	if pw.err != nil {
		return Entry{}, pw.err
	}
	pw.entries = append(pw.entries, e)
	return e, nil
}

func putRecordHeader(b []byte, e Entry, sum [ChecksumSize]byte) {
	copy(b[:32], e.ID[:])
	b[32] = byte(e.Type)
	binary.BigEndian.PutUint32(b[33:37], e.Length)
	copy(b[37:], sum[:])
}

// Close writes the trailer and flushes. It does not close the underlying
// writer. It returns the BLAKE3-256 of the whole pack (its name).
func (pw *Writer) Close() ([32]byte, error) {
	if pw.closed {
		return [32]byte{}, fmt.Errorf("%w: writer closed", ErrFormat)
	}
	pw.closed = true
	var tr [TrailerSize]byte
	copy(tr[:4], trailerMagic[:])
	binary.BigEndian.PutUint32(tr[4:], uint32(len(pw.entries))) //nolint:gosec // count ≤ MaxSize/RecordHeaderSize
	pw.write(tr[:])
	if pw.err == nil {
		pw.err = pw.w.Flush()
	}
	if pw.err != nil {
		return [32]byte{}, pw.err
	}
	var name [32]byte
	if pw.h != nil {
		copy(name[:], pw.h.Sum(nil))
	}
	return name, nil
}

// ReadRecord reads and verifies the record at e.Offset of length e.Length and
// returns its blob. The record's ID and type must equal e's.
func ReadRecord(ra io.ReaderAt, e Entry) ([]byte, error) {
	if e.Length > MaxBlob {
		return nil, fmt.Errorf("%w: blob length %d", ErrFormat, e.Length)
	}
	buf := make([]byte, RecordHeaderSize+int(e.Length))
	if _, err := ra.ReadAt(buf, int64(e.Offset)); err != nil {
		return nil, fmt.Errorf("pack: read record at %d: %w", e.Offset, err)
	}
	got, sum := parseRecordHeader(buf)
	got.Offset = e.Offset
	if got.ID != e.ID {
		return nil, ErrID
	}
	if got.Type != e.Type || got.Length != e.Length {
		return nil, fmt.Errorf("%w: record header %+v, want %+v", ErrFormat, got, e)
	}
	blob := buf[RecordHeaderSize:]
	if Checksum(got.ID, got.Type, blob) != sum {
		return nil, ErrChecksum
	}
	return blob, nil
}

func parseRecordHeader(b []byte) (Entry, [ChecksumSize]byte) {
	var e Entry
	copy(e.ID[:], b[:32])
	e.Type = Type(b[32])
	e.Length = binary.BigEndian.Uint32(b[33:37])
	return e, [ChecksumSize]byte(b[37:RecordHeaderSize])
}

// ScanResult is the outcome of Scan.
type ScanResult struct {
	Kind    Kind
	Entries []Entry // records that passed the checks, in file order
	Sealed  bool    // a valid trailer follows the last record and ends the file
	GoodEnd int64   // offset just past the last good record (cut point for a damaged tail)
	Err     error   // first problem found after GoodEnd; nil if the pack is intact
}

// Scan walks the records of a pack of the given size, verifying each checksum.
// It stops at the first damaged record or at the trailer. An error is
// returned only for an unreadable or invalid header; damage after the header
// is reported in ScanResult.Err.
func Scan(ra io.ReaderAt, size int64) (ScanResult, error) {
	var hb [HeaderSize]byte
	if size < HeaderSize {
		return ScanResult{}, fmt.Errorf("%w: pack too short (%d bytes)", ErrFormat, size)
	}
	if _, err := ra.ReadAt(hb[:], 0); err != nil {
		return ScanResult{}, fmt.Errorf("pack: read header: %w", err)
	}
	k, err := ParseHeader(hb[:])
	if err != nil {
		return ScanResult{}, err
	}
	res := ScanResult{Kind: k, GoodEnd: HeaderSize}
	off := int64(HeaderSize)
	var rh [RecordHeaderSize]byte
	for {
		if size-off == TrailerSize {
			var tr [TrailerSize]byte
			if _, err := ra.ReadAt(tr[:], off); err != nil {
				res.Err = fmt.Errorf("pack: read trailer: %w", err)
				return res, nil
			}
			if [4]byte(tr[:4]) == trailerMagic && int(binary.BigEndian.Uint32(tr[4:])) == len(res.Entries) {
				res.Sealed = true
				return res, nil
			}
		}
		if size-off < RecordHeaderSize {
			if size != off {
				res.Err = fmt.Errorf("%w: %d trailing bytes at %d", ErrFormat, size-off, off)
			} else {
				res.Err = fmt.Errorf("%w: no trailer", ErrFormat)
			}
			return res, nil
		}
		if _, err := ra.ReadAt(rh[:], off); err != nil {
			res.Err = fmt.Errorf("pack: read record header at %d: %w", off, err)
			return res, nil
		}
		e, _ := parseRecordHeader(rh[:])
		e.Offset = uint32(off) //nolint:gosec // off < size ≤ MaxSize checked below
		end := off + RecordHeaderSize + int64(e.Length)
		if !e.Type.Valid() || e.Type.Kind() != k || e.Length > MaxBlob || end > size || end > MaxSize {
			res.Err = fmt.Errorf("%w: bad record header at %d", ErrFormat, off)
			return res, nil
		}
		if _, err := ReadRecord(ra, e); err != nil {
			res.Err = fmt.Errorf("record at %d: %w", off, err)
			return res, nil
		}
		res.Entries = append(res.Entries, e)
		off = end
		res.GoodEnd = off
	}
}
