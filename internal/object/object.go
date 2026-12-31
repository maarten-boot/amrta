// SPDX-License-Identifier: MIT

// Package object seals and opens metadata objects (trees, snapshots) as meta
// envelopes, and names plain objects (ADR-0006 P-13, P-14).
//
// Meta payload: when compressed, uvarint(plain length) ‖ zstd bytes, so the
// reader knows the size to expect; uncompressed payloads are the plain bytes.
// The block ID is HMAC over SHA-256 of the plain CBOR, so an unchanged tree
// has the same ID in every snapshot and is stored once.
package object

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"lukechampine.com/blake3"

	"github.com/maarten-boot/amrta/internal/compress"
	"github.com/maarten-boot/amrta/internal/crypt"
)

// SealMeta compresses (if it helps and b ≤ compress.MaxSize) and encrypts the CBOR bytes b as a meta
// envelope. c may be nil (no compression). The envelope is appended to dst.
func SealMeta(k *crypt.Keys, c *compress.Compressor, b, dst []byte) (crypt.BlockID, []byte) {
	sum := sha256.Sum256(b)
	if c != nil && len(b) <= compress.MaxSize {
		buf := binary.AppendUvarint(make([]byte, 0, len(b)/2+binary.MaxVarintLen64), uint64(len(b)))
		out, alg := c.Compress(buf, b)
		if alg == compress.Zstd && len(out) < len(b) {
			return k.SealMetaTo(dst, sum, out, compress.Zstd)
		}
	}
	return k.SealMetaTo(dst, sum, b, compress.None)
}

// OpenMeta decrypts, decompresses and verifies a meta envelope stored under
// id, returning the plain CBOR bytes.
func OpenMeta(k *crypt.Keys, id crypt.BlockID, env []byte) ([]byte, error) {
	p, alg, err := k.Open(id, env)
	if err != nil {
		return nil, err
	}
	switch alg {
	case compress.None:
	case compress.Zstd:
		n, w := binary.Uvarint(p)
		if w <= 0 || n > compress.MaxSize {
			return nil, fmt.Errorf("%w: meta length prefix", crypt.ErrFormat)
		}
		p, err = compress.Decompress(nil, p[w:], alg, int(n))
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%w: compression %v", crypt.ErrFormat, alg)
	}
	if k.MetaID(sha256.Sum256(p)) != id {
		return nil, crypt.ErrID
	}
	return p, nil
}

// PlainID names a plain object: BLAKE3-256 of its bytes (P-14).
func PlainID(b []byte) crypt.BlockID { return blake3.Sum256(b) }
