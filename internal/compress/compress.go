// SPDX-License-Identifier: MIT

// Package compress compresses chunks before encryption (Spec S-3).
//
// Output must be deterministic for a given (algorithm, level, input):
// in shared privacy mode the block ID is a hash of the ciphertext, so two
// clients only deduplicate if they produce identical compressed bytes.
// The encoder therefore runs single-threaded with fixed options, and a
// golden test pins the output.
package compress

import (
	"errors"
	"fmt"
	"runtime"
	"sync"

	"github.com/klauspost/compress/zstd"
)

// Algorithm identifies how a chunk payload is encoded. Stored on disk:
// never renumber.
type Algorithm uint8

// Algorithms.
const (
	None Algorithm = 0
	Zstd Algorithm = 1
)

func (a Algorithm) String() string {
	switch a {
	case None:
		return "none"
	case Zstd:
		return "zstd"
	}
	return fmt.Sprintf("unknown(%d)", uint8(a))
}

// DefaultLevel is the zstd level for new repositories unless configured
// (Spec S-3.1). 1 since M2e: about twice the speed of 3 for a few percent
// less compression (architecture/Benchmarks.md). Existing repositories keep
// the level stored in their config.
const DefaultLevel = 1

// Errors.
var (
	ErrAlgorithm = errors.New("compress: unknown algorithm")
	ErrLevel     = errors.New("compress: invalid level")
	ErrSize      = errors.New("compress: decoded size mismatch")
)

// Compressor holds a reusable encoder for one level. Safe for concurrent use.
type Compressor struct {
	enc   *zstd.Encoder
	level int
}

// NewCompressor returns a Compressor for zstd level 1..22.
func NewCompressor(level int) (*Compressor, error) {
	if level < 1 || level > 22 {
		return nil, fmt.Errorf("%w: %d", ErrLevel, level)
	}
	enc, err := zstd.NewWriter(nil,
		zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(level)),
		// Number of EncodeAll calls that may run in parallel. Each call
		// still runs on one goroutine, so output does not depend on it
		// (golden test, TestConcurrentDeterministic). With 1, all backup
		// workers queued on a single encoder (M2e profile).
		zstd.WithEncoderConcurrency(runtime.GOMAXPROCS(0)),
		zstd.WithEncoderCRC(false), // chunk integrity comes from AEAD + content key
		zstd.WithZeroFrames(true),
		zstd.WithSingleSegment(true),
		zstd.WithWindowSize(1<<20),
	)
	if err != nil {
		return nil, err
	}
	return &Compressor{enc: enc, level: level}, nil
}

// Level returns the configured zstd level.
func (c *Compressor) Level() int { return c.level }

// MaxSize is the largest plaintext Decompress accepts (largest chunk).
const MaxSize = 64 << 20

// Compress appends the encoded form of src to dst and returns it with the
// algorithm used. If compression does not make src smaller (S-3.2) the
// result is src itself with None.
func (c *Compressor) Compress(dst, src []byte) ([]byte, Algorithm) {
	if len(src) == 0 {
		return append(dst, src...), None
	}
	out := c.enc.EncodeAll(src, dst)
	if len(out)-len(dst) >= len(src) {
		return append(out[:len(dst)], src...), None
	}
	return out, Zstd
}

var (
	decOnce sync.Once
	dec     *zstd.Decoder
	decErr  error
)

func decoder() (*zstd.Decoder, error) {
	decOnce.Do(func() {
		dec, decErr = zstd.NewReader(nil,
			zstd.WithDecoderConcurrency(0),
			zstd.WithDecoderMaxMemory(MaxSize),
			zstd.IgnoreChecksum(true),
		)
	})
	return dec, decErr
}

// Decompress appends the decoded payload to dst. size is the plaintext
// length from the chunk's content key; any other result is an error, which
// also bounds memory against malicious input.
func Decompress(dst, src []byte, alg Algorithm, size int) ([]byte, error) {
	switch alg {
	case None:
		if len(src) != size {
			return nil, fmt.Errorf("%w: %d bytes, want %d", ErrSize, len(src), size)
		}
		return append(dst, src...), nil
	case Zstd:
		d, err := decoder()
		if err != nil {
			return nil, err
		}
		if size < 0 || size > MaxSize {
			return nil, fmt.Errorf("%w: size %d out of range", ErrSize, size)
		}
		if cap(dst)-len(dst) < size {
			nd := make([]byte, len(dst), len(dst)+size)
			copy(nd, dst)
			dst = nd
		}
		out, err := d.DecodeAll(src, dst)
		if err != nil {
			return nil, fmt.Errorf("compress: zstd: %w", err)
		}
		if len(out)-len(dst) != size {
			return nil, fmt.Errorf("%w: %d bytes, want %d", ErrSize, len(out)-len(dst), size)
		}
		return out, nil
	}
	return nil, fmt.Errorf("%w: %d", ErrAlgorithm, alg)
}
