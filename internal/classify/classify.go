// SPDX-License-Identifier: MIT

// Package classify decides a file's chunking class from its content
// (Spec S-2.3, S-2.4).
//
// Classification looks at content only, never at the file name, so every
// client cuts the same file the same way (needed for cross-client dedup).
// It is pure integer arithmetic: the same sample gives the same class on
// every CPU, OS and Go version.
package classify

import (
	"bytes"
	"fmt"
	"math/bits"
)

// Class selects chunk parameters and compression. Values are stored in
// file records: never renumber.
type Class uint8

// Classes. Zero is invalid so an unset field is detectable.
const (
	Invalid    Class = 0
	Default    Class = 1 // CDC 4/16/64 KiB, zstd
	Compressed Class = 2 // CDC 64/256/1024 KiB, no compression
	Fixed      Class = 3 // fixed-size blocks; chosen by path rule, not by Classify
)

func (c Class) String() string {
	switch c {
	case Default:
		return "default"
	case Compressed:
		return "compressed"
	case Fixed:
		return "fixed"
	}
	return fmt.Sprintf("invalid(%d)", uint8(c))
}

const (
	// SampleSize is how many leading bytes of a file Classify needs.
	SampleSize = 64 << 10
	// MinEntropySample is the smallest sample the entropy test uses;
	// smaller samples bias entropy low and fall back to Default.
	MinEntropySample = 16 << 10
	// EntropyScale is the fixed-point scale of Entropy results.
	EntropyScale = 1 << 16
	// Threshold is 7.95 bits/byte in fixed point: at or above means Compressed.
	Threshold = 795 * EntropyScale / 100
)

type magic struct {
	off int
	sig []byte
}

// magics are signatures of formats whose payload is already compressed.
var magics = []magic{
	{0, []byte{0xFF, 0xD8, 0xFF}},                 // JPEG
	{0, []byte("\x89PNG\r\n\x1a\n")},              // PNG
	{0, []byte("GIF8")},                           // GIF
	{8, []byte("WEBP")},                           // WebP (RIFF....WEBP)
	{4, []byte("ftyp")},                           // MP4, MOV, M4A, HEIC, AVIF, 3GP
	{0, []byte{0x1A, 0x45, 0xDF, 0xA3}},           // Matroska, WebM
	{0, []byte("OggS")},                           // Ogg (Vorbis, Opus, Theora)
	{0, []byte("fLaC")},                           // FLAC
	{0, []byte("ID3")},                            // MP3 with ID3v2 tag
	{0, []byte("PK\x03\x04")},                     // ZIP, JAR, APK, DOCX, ODT, EPUB
	{0, []byte{0x1F, 0x8B}},                       // gzip
	{0, []byte{0xFD, '7', 'z', 'X', 'Z', 0x00}},   // xz
	{0, []byte{0x28, 0xB5, 0x2F, 0xFD}},           // zstd
	{0, []byte("BZh")},                            // bzip2
	{0, []byte{'7', 'z', 0xBC, 0xAF, 0x27, 0x1C}}, // 7-Zip
	{0, []byte("Rar!\x1a\x07")},                   // RAR
	{0, []byte{0x04, 0x22, 0x4D, 0x18}},           // LZ4 frame
	{0, []byte("\x89LZO\x00\r\n\x1a\n")},          // lzop
	{0, []byte{0x00, 0x00, 0x00, 0x0C, 'j', 'P'}}, // JPEG 2000
}

// Magic reports whether sample starts with a known compressed-format signature.
func Magic(sample []byte) bool {
	for _, m := range magics {
		if len(sample) >= m.off+len(m.sig) && bytes.Equal(sample[m.off:m.off+len(m.sig)], m.sig) {
			return true
		}
	}
	return false
}

// Classify returns Default or Compressed for a file whose first bytes are
// sample (pass up to SampleSize bytes; more is ignored).
func Classify(sample []byte) Class {
	if len(sample) > SampleSize {
		sample = sample[:SampleSize]
	}
	if Magic(sample) {
		return Compressed
	}
	if len(sample) >= MinEntropySample && Entropy(sample) >= Threshold {
		return Compressed
	}
	return Default
}

// Entropy returns the Shannon entropy of the byte distribution of data in
// bits per byte, scaled by EntropyScale (8 bits = 8*EntropyScale).
// Computed as (n·log2 n − Σ cᵢ·log2 cᵢ) / n with integer fixed-point log2.
func Entropy(data []byte) uint32 {
	n := uint64(len(data))
	if n == 0 {
		return 0
	}
	var counts [256]uint64
	for _, b := range data {
		counts[b]++
	}
	// log2 values have 32 fraction bits; sums use 128-bit arithmetic.
	var sumHi, sumLo uint64
	for _, c := range counts {
		if c > 1 {
			hi, lo := bits.Mul64(c, log2fp(c))
			var carry uint64
			sumLo, carry = bits.Add64(sumLo, lo, 0)
			sumHi += hi + carry
		}
	}
	totHi, totLo := bits.Mul64(n, log2fp(n))
	// diff = n·log2 n − Σ c·log2 c; floor rounding can make it dip below 0
	// only for a single-valued distribution, whose entropy is 0.
	if sumHi > totHi || (sumHi == totHi && sumLo >= totLo) {
		return 0
	}
	diffLo, borrow := bits.Sub64(totLo, sumLo, 0)
	diffHi := totHi - sumHi - borrow
	// result = diff / n / 2^32 * EntropyScale = diff / (n · 2^16)
	q, _ := bits.Div64(diffHi, diffLo, n)
	return uint32(q >> 16) //nolint:gosec // q>>16 <= 8*2^16, fits
}

// log2fp returns log2(x) in fixed point with 32 fraction bits, for x >= 1.
// Exact integer algorithm (bit-by-bit squaring); deterministic everywhere.
func log2fp(x uint64) uint64 {
	ip := uint64(bits.Len64(x) - 1) //nolint:gosec // x >= 1
	// y = x / 2^ip in Q1.62, i.e. in [2^62, 2^63)
	var y uint64
	if ip <= 62 {
		y = x << (62 - ip)
	} else {
		y = x >> (ip - 62)
	}
	var frac uint64
	for i := 31; i >= 0; i-- {
		hi, lo := bits.Mul64(y, y) // y² in Q2.124
		y = hi<<2 | lo>>62         // back to Q1.62 (value in [1, 4))
		if y >= 1<<63 {            // >= 2.0
			y >>= 1
			frac |= 1 << uint(i)
		}
	}
	return ip<<32 | frac
}
