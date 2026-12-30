// SPDX-License-Identifier: MIT

// Package hash computes content identity keys (Spec S-2.5).
//
// A Key is the triple [SHA-256, BLAKE3-256, length] of plaintext content.
// Two hash functions with different constructions (Merkle–Damgård vs.
// ARX tree) make accidental or engineered collisions on both practically
// impossible, and the length makes keys cheap to sanity-check.
package hash

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strings"

	"lukechampine.com/blake3"
)

// Sizes of the key parts and of the binary encoding.
const (
	SHA256Size = sha256.Size
	BLAKE3Size = 32
	// KeySize is the length of Key.MarshalBinary output.
	KeySize = SHA256Size + BLAKE3Size + 8
)

// Key identifies content by two hashes and its length.
type Key struct {
	SHA256 [SHA256Size]byte
	BLAKE3 [BLAKE3Size]byte
	Len    uint64
}

// Sum returns the Key of data.
func Sum(data []byte) Key {
	k := Key{SHA256: sha256.Sum256(data), Len: uint64(len(data))}
	k.BLAKE3 = blake3.Sum256(data)
	return k
}

// IsZero reports whether k is the zero Key (no content hashed).
func (k Key) IsZero() bool { return k == Key{} }

// Equal reports whether k and o are identical.
func (k Key) Equal(o Key) bool { return k == o }

// Compare orders keys bytewise by SHA-256, then BLAKE3, then length.
func (k Key) Compare(o Key) int {
	if c := bytes.Compare(k.SHA256[:], o.SHA256[:]); c != 0 {
		return c
	}
	if c := bytes.Compare(k.BLAKE3[:], o.BLAKE3[:]); c != 0 {
		return c
	}
	switch {
	case k.Len < o.Len:
		return -1
	case k.Len > o.Len:
		return 1
	}
	return 0
}

// MarshalBinary encodes k as SHA-256 || BLAKE3 || big-endian uint64 length.
func (k Key) MarshalBinary() ([]byte, error) {
	return k.AppendBinary(make([]byte, 0, KeySize))
}

// AppendBinary appends the binary encoding of k to b.
func (k Key) AppendBinary(b []byte) ([]byte, error) {
	b = append(b, k.SHA256[:]...)
	b = append(b, k.BLAKE3[:]...)
	return binary.BigEndian.AppendUint64(b, k.Len), nil
}

// ErrKeySize is returned when decoding a key of the wrong length.
var ErrKeySize = errors.New("hash: invalid key size")

// UnmarshalBinary decodes the encoding produced by MarshalBinary.
func (k *Key) UnmarshalBinary(b []byte) error {
	if len(b) != KeySize {
		return fmt.Errorf("%w: %d bytes, want %d", ErrKeySize, len(b), KeySize)
	}
	copy(k.SHA256[:], b[:SHA256Size])
	copy(k.BLAKE3[:], b[SHA256Size:SHA256Size+BLAKE3Size])
	k.Len = binary.BigEndian.Uint64(b[SHA256Size+BLAKE3Size:])
	return nil
}

// String returns "sha256hex:blake3hex:len", for logs and debugging.
func (k Key) String() string {
	return hex.EncodeToString(k.SHA256[:]) + ":" + hex.EncodeToString(k.BLAKE3[:]) + ":" + fmt.Sprint(k.Len)
}

// ErrKeyFormat is returned by ParseKey for malformed input.
var ErrKeyFormat = errors.New("hash: malformed key string")

// ParseKey parses the canonical String form of a Key (lowercase hex,
// decimal length without sign or leading zeros).
func ParseKey(s string) (Key, error) {
	var k Key
	parts := strings.Split(s, ":")
	if len(parts) != 3 {
		return k, ErrKeyFormat
	}
	if err := decodeHex(k.SHA256[:], parts[0]); err != nil {
		return k, err
	}
	if err := decodeHex(k.BLAKE3[:], parts[1]); err != nil {
		return k, err
	}
	var n uint64
	if _, err := fmt.Sscan(parts[2], &n); err != nil || fmt.Sprint(n) != parts[2] {
		return k, ErrKeyFormat
	}
	k.Len = n
	return k, nil
}

// decodeHex accepts only canonical lowercase hex of exactly len(dst) bytes.
func decodeHex(dst []byte, s string) error {
	if hex.DecodedLen(len(s)) != len(dst) || strings.ContainsAny(s, "ABCDEF") {
		return ErrKeyFormat
	}
	if _, err := hex.Decode(dst, []byte(s)); err != nil {
		return ErrKeyFormat
	}
	return nil
}

// Hasher computes a Key incrementally; it implements io.Writer.
// Use it for whole files streamed in pieces.
type Hasher struct {
	sha hash.Hash
	b3  *blake3.Hasher
	n   uint64
}

// New returns an empty Hasher.
func New() *Hasher {
	return &Hasher{sha: sha256.New(), b3: blake3.New(BLAKE3Size, nil)}
}

// Write adds p to the running hashes. It never returns an error.
func (h *Hasher) Write(p []byte) (int, error) {
	_, _ = h.sha.Write(p) // hash.Hash.Write never fails
	_, _ = h.b3.Write(p)
	h.n += uint64(len(p))
	return len(p), nil
}

// Key returns the Key of all data written so far. It does not reset h.
func (h *Hasher) Key() Key {
	var k Key
	h.sha.Sum(k.SHA256[:0])
	h.b3.Sum(k.BLAKE3[:0])
	k.Len = h.n
	return k
}

// Reset clears h for reuse.
func (h *Hasher) Reset() {
	h.sha.Reset()
	h.b3.Reset()
	h.n = 0
}
