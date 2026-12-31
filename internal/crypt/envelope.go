// SPDX-License-Identifier: MIT

package crypt

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"lukechampine.com/blake3"

	"github.com/maarten-boot/amrta/internal/compress"
	"github.com/maarten-boot/amrta/internal/hash"
)

type cipherAEAD = cipher.AEAD

// BlockID names a stored envelope on the server.
type BlockID [32]byte

func (id BlockID) String() string { return hex.EncodeToString(id[:]) }

// Mode is the envelope privacy mode. Stored on disk: never renumber.
type Mode uint8

// Modes (S-4.1, S-4.4).
const (
	Full   Mode = 1 // private to one client
	Shared Mode = 2 // convergent, deduplicated across clients
	Meta   Mode = 3 // client metadata (records, trees, snapshots)
)

func (m Mode) String() string {
	switch m {
	case Full:
		return "full"
	case Shared:
		return "shared"
	case Meta:
		return "meta"
	}
	return fmt.Sprintf("unknown(%d)", uint8(m))
}

// Envelope layout v1 (ADR-0004).
const (
	magic0, magic1 = 'A', 'M'
	Version        = 1
	aeadXChaCha    = 1
	HeaderSize     = 8
	NonceSize      = 24
	TagSize        = 16
	// Overhead is the number of bytes an envelope adds to its payload.
	Overhead = HeaderSize + NonceSize + TagSize
)

// Header is the parsed fixed part of an envelope.
type Header struct {
	Mode        Mode
	Compression compress.Algorithm
}

func (h Header) bytes() [HeaderSize]byte {
	return [HeaderSize]byte{magic0, magic1, Version, byte(h.Mode), byte(h.Compression), aeadXChaCha, 0, 0}
}

// ParseHeader validates and decodes the header of env.
func ParseHeader(env []byte) (Header, error) {
	if len(env) < Overhead {
		return Header{}, fmt.Errorf("%w: envelope too short (%d bytes)", ErrFormat, len(env))
	}
	if env[0] != magic0 || env[1] != magic1 || env[2] != Version || env[5] != aeadXChaCha || env[6] != 0 || env[7] != 0 {
		return Header{}, fmt.Errorf("%w: bad envelope header % x", ErrFormat, env[:HeaderSize])
	}
	h := Header{Mode: Mode(env[3]), Compression: compress.Algorithm(env[4])}
	if h.Mode < Full || h.Mode > Meta {
		return Header{}, fmt.Errorf("%w: mode %d", ErrFormat, env[3])
	}
	if h.Compression != compress.None && h.Compression != compress.Zstd {
		return Header{}, fmt.Errorf("%w: compression %d", ErrFormat, env[4])
	}
	return h, nil
}

// seal appends the envelope to dst and returns the extended slice.
func seal(dst []byte, a cipher.AEAD, h Header, nonce, payload, extraAAD []byte) []byte {
	hb := h.bytes()
	dst = grow(dst, Overhead+len(payload))
	dst = append(dst, hb[:]...)
	dst = append(dst, nonce...)
	var aadBuf [HeaderSize + 32]byte
	aad := append(append(aadBuf[:0], hb[:]...), extraAAD...)
	return a.Seal(dst, nonce, payload, aad)
}

// open appends the decrypted payload of env to dst.
func open(dst []byte, a cipher.AEAD, env, extraAAD []byte) ([]byte, error) {
	var aadBuf [HeaderSize + 32]byte
	aad := append(append(aadBuf[:0], env[:HeaderSize]...), extraAAD...)
	out, err := a.Open(dst, env[HeaderSize:HeaderSize+NonceSize], env[HeaderSize+NonceSize:], aad)
	if err != nil {
		return dst, ErrAuth
	}
	return out, nil
}

// grow makes room for n more bytes in b without changing its length.
func grow(b []byte, n int) []byte {
	if cap(b)-len(b) >= n {
		return b
	}
	nb := make([]byte, len(b), len(b)+n)
	copy(nb, b)
	return nb
}

func randomNonce() [NonceSize]byte {
	var n [NonceSize]byte
	if _, err := rand.Read(n[:]); err != nil {
		panic(fmt.Sprintf("crypt: random: %v", err)) // crypto/rand never fails on supported systems
	}
	return n
}

// FullID returns the block ID of a full-mode chunk with content key ck.
func (k *Keys) FullID(ck hash.Key) BlockID {
	b, _ := ck.MarshalBinary()
	return k.mac(b)
}

// SealFull encrypts a private chunk (S-4.1 full). payload is the
// (possibly compressed) chunk; comp says how it was compressed.
func (k *Keys) SealFull(ck hash.Key, payload []byte, comp compress.Algorithm) (BlockID, []byte) {
	return k.SealFullTo(nil, ck, payload, comp)
}

// SealFullTo is SealFull appending the envelope to dst (reuse buffers in
// hot loops). dst and payload must not overlap.
func (k *Keys) SealFullTo(dst []byte, ck hash.Key, payload []byte, comp compress.Algorithm) (BlockID, []byte) {
	id := k.FullID(ck)
	nonce := randomNonce()
	return id, seal(dst, newAEAD(k.data), Header{Mode: Full, Compression: comp}, nonce[:], payload, id[:])
}

// MetaID returns the block ID of a metadata object with plaintext SHA-256 sum.
func (k *Keys) MetaID(sum [sha256.Size]byte) BlockID {
	return k.mac([]byte("meta"), sum[:])
}

// SealMeta encrypts a metadata object (S-4.4). sum is the SHA-256 of the
// uncompressed object; payload its (possibly compressed) bytes.
func (k *Keys) SealMeta(sum [sha256.Size]byte, payload []byte, comp compress.Algorithm) (BlockID, []byte) {
	return k.SealMetaTo(nil, sum, payload, comp)
}

// SealMetaTo is SealMeta appending the envelope to dst.
func (k *Keys) SealMetaTo(dst []byte, sum [sha256.Size]byte, payload []byte, comp compress.Algorithm) (BlockID, []byte) {
	id := k.MetaID(sum)
	nonce := randomNonce()
	return id, seal(dst, newAEAD(k.meta), Header{Mode: Meta, Compression: comp}, nonce[:], payload, id[:])
}

// Open decrypts a full- or meta-mode envelope stored under id.
func (k *Keys) Open(id BlockID, env []byte) (payload []byte, comp compress.Algorithm, err error) {
	return k.OpenTo(nil, id, env)
}

// OpenTo is Open appending the payload to dst. On error dst is returned
// unchanged in length.
func (k *Keys) OpenTo(dst []byte, id BlockID, env []byte) (payload []byte, comp compress.Algorithm, err error) {
	h, err := ParseHeader(env)
	if err != nil {
		return nil, 0, err
	}
	var key []byte
	switch h.Mode {
	case Full:
		key = k.data
	case Meta:
		key = k.meta
	default:
		return nil, 0, fmt.Errorf("%w: %v envelope needs OpenShared", ErrFormat, h.Mode)
	}
	p, err := open(dst, newAEAD(key), env, id[:])
	if err != nil {
		return nil, 0, err
	}
	return p, h.Compression, nil
}

func convergent(ck hash.Key, groupSecret []byte) (key, nonce []byte) {
	ikm, _ := ck.MarshalBinary()
	return derive(ikm, groupSecret, labelConvKey, KeySize), derive(ikm, groupSecret, labelConvNonce, NonceSize)
}

// SharedID returns the block ID of a shared-mode envelope: BLAKE3-256 of it.
func SharedID(env []byte) BlockID { return blake3.Sum256(env) }

// SealShared encrypts a chunk with convergent encryption (S-4.1 shared,
// S-4.6). groupSecret may be nil (server-wide sharing, ADR-0004 A-3).
// The result is deterministic for the same (ck, groupSecret, payload, comp).
func SealShared(ck hash.Key, groupSecret, payload []byte, comp compress.Algorithm) (BlockID, []byte) {
	return SealSharedTo(nil, ck, groupSecret, payload, comp)
}

// SealSharedTo is SealShared appending the envelope to dst.
func SealSharedTo(dst []byte, ck hash.Key, groupSecret, payload []byte, comp compress.Algorithm) (BlockID, []byte) {
	key, nonce := convergent(ck, groupSecret)
	start := len(dst)
	out := seal(dst, newAEAD(key), Header{Mode: Shared, Compression: comp}, nonce, payload, nil)
	clear(key)
	return SharedID(out[start:]), out
}

// VerifyShared checks that env is a well-formed shared envelope whose ID is id.
// The server calls this on upload (anti-poisoning, S-4.6).
func VerifyShared(id BlockID, env []byte) error {
	h, err := ParseHeader(env)
	if err != nil {
		return err
	}
	if h.Mode != Shared {
		return fmt.Errorf("%w: mode %v, want shared", ErrFormat, h.Mode)
	}
	got := SharedID(env)
	if !hmac.Equal(got[:], id[:]) {
		return ErrID
	}
	return nil
}

// OpenShared verifies and decrypts a shared envelope. The caller must still
// check the decompressed plaintext against ck (S-4.7).
func OpenShared(ck hash.Key, groupSecret []byte, id BlockID, env []byte) ([]byte, compress.Algorithm, error) {
	return OpenSharedTo(nil, ck, groupSecret, id, env)
}

// OpenSharedTo is OpenShared appending the payload to dst.
func OpenSharedTo(dst []byte, ck hash.Key, groupSecret []byte, id BlockID, env []byte) ([]byte, compress.Algorithm, error) {
	if err := VerifyShared(id, env); err != nil {
		return nil, 0, err
	}
	key, _ := convergent(ck, groupSecret)
	defer clear(key)
	p, err := open(dst, newAEAD(key), env, nil)
	if err != nil {
		return nil, 0, err
	}
	return p, compress.Algorithm(env[4]), nil
}
