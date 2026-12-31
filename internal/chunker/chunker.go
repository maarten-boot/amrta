// SPDX-License-Identifier: MIT

// Package chunker splits a byte stream into chunks (Spec S-2.1, S-2.2).
//
// The content-defined chunker implements FastCDC (Xia et al., 2016/2020)
// with normalized chunking level 2 and cut-point skipping. Cut points
// depend only on nearby content, so inserting or deleting bytes changes
// only the chunks around the edit and the rest still deduplicate.
//
// Cut points are part of the repository format: the gear table, the
// masks and the cut rule must never change for a given format version,
// or chunks stop deduplicating against data stored earlier.
package chunker

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
)

// Limits on chunk sizes accepted by Params.Validate.
const (
	MinSize = 64       // smallest allowed Params.Min
	MaxSize = 64 << 20 // largest allowed Params.Max
)

// Params are content-defined chunking sizes in bytes.
// Avg must be a power of two; Min < Avg < Max.
type Params struct {
	Min, Avg, Max int
}

// Default per-class parameters (Spec S-2.4). Fixed per repository.
var (
	DefaultParams    = Params{Min: 4 << 10, Avg: 16 << 10, Max: 64 << 10}
	CompressedParams = Params{Min: 64 << 10, Avg: 256 << 10, Max: 1 << 20}
)

// DefaultFixedSize is the block size for fixed-size chunking.
const DefaultFixedSize = 1 << 20

// ErrParams reports invalid chunking parameters.
var ErrParams = errors.New("chunker: invalid parameters")

// Validate checks p.
func (p Params) Validate() error {
	switch {
	case p.Min < MinSize:
		return fmt.Errorf("%w: Min %d < %d", ErrParams, p.Min, MinSize)
	case p.Max > MaxSize:
		return fmt.Errorf("%w: Max %d > %d", ErrParams, p.Max, MaxSize)
	case p.Min >= p.Avg || p.Avg >= p.Max:
		return fmt.Errorf("%w: need Min < Avg < Max, got %d/%d/%d", ErrParams, p.Min, p.Avg, p.Max)
	case p.Avg&(p.Avg-1) != 0:
		return fmt.Errorf("%w: Avg %d not a power of two", ErrParams, p.Avg)
	case bits.TrailingZeros(uint(p.Avg)) < 4:
		return fmt.Errorf("%w: Avg %d too small", ErrParams, p.Avg)
	}
	return nil
}

// gear is the FastCDC gear table: gear[i] = first 8 bytes (big-endian) of
// SHA-256("amrta-fastcdc-gear-v1" || i). Frozen; see package doc.
var gear = func() (g [256]uint64) {
	seed := []byte("amrta-fastcdc-gear-v1\x00")
	for i := range g {
		seed[len(seed)-1] = byte(i)
		s := sha256.Sum256(seed)
		g[i] = binary.BigEndian.Uint64(s[:8])
	}
	return g
}()

// Chunk is one piece of the stream.
type Chunk struct {
	Offset uint64 // position of Data in the stream
	Data   []byte // valid only until the next call to Next
}

// Splitter yields consecutive chunks. Next returns io.EOF after the last chunk.
type Splitter interface {
	Next() (Chunk, error)
}

// cutFunc returns the length of the next chunk in data. len(data) is at
// least the maximum chunk size unless the stream is at EOF.
type cutFunc func(data []byte) int

type splitter struct {
	r      io.Reader
	cut    cutFunc
	max    int
	buf    []byte
	start  int // first unread byte in buf
	end    int // end of valid data in buf
	eof    bool
	offset uint64
}

// New returns a FastCDC Splitter reading from r.
func New(r io.Reader, p Params) (Splitter, error) {
	return NewBuffered(r, p, nil)
}

// BufferSize is the read buffer a Splitter for chunks up to maxChunk uses.
func BufferSize(maxChunk int) int { return max(2*maxChunk, 256<<10) }

// NewBuffered is New reusing buf as the read buffer when it holds at least
// BufferSize(p.Max) bytes (saves an allocation per file). buf must not be
// used elsewhere until the Splitter is done.
func NewBuffered(r io.Reader, p Params, buf []byte) (Splitter, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	b := bits.TrailingZeros(uint(p.Avg))
	maskS := ^uint64(0) << (64 - (b + 2)) // harder to match below Avg
	maskL := ^uint64(0) << (64 - (b - 2)) // easier to match above Avg
	cut := func(data []byte) int { return cdcCut(data, p.Min, p.Avg, p.Max, maskS, maskL) }
	return newSplitter(r, cut, p.Max, buf), nil
}

// NewFixed returns a Splitter producing size-byte chunks (last may be shorter).
func NewFixed(r io.Reader, size int) (Splitter, error) {
	if size < MinSize || size > MaxSize {
		return nil, fmt.Errorf("%w: fixed size %d outside [%d, %d]", ErrParams, size, MinSize, MaxSize)
	}
	return newSplitter(r, func(data []byte) int { return min(size, len(data)) }, size, nil), nil
}

func newSplitter(r io.Reader, cut cutFunc, maxChunk int, buf []byte) *splitter {
	n := BufferSize(maxChunk)
	if cap(buf) < n {
		buf = make([]byte, n)
	}
	return &splitter{r: r, cut: cut, max: maxChunk, buf: buf[:n]}
}

func cdcCut(data []byte, minSize, avg, maxSize int, maskS, maskL uint64) int {
	n := len(data)
	if n <= minSize {
		return n
	}
	end := min(n, maxSize)
	normal := min(avg, end)
	var fp uint64
	i := minSize
	for ; i < normal; i++ {
		fp = fp<<1 + gear[data[i]]
		if fp&maskS == 0 {
			return i + 1
		}
	}
	for ; i < end; i++ {
		fp = fp<<1 + gear[data[i]]
		if fp&maskL == 0 {
			return i + 1
		}
	}
	return end
}

// fill reads until at least max bytes are buffered or EOF.
func (s *splitter) fill() error {
	if s.end-s.start >= s.max || s.eof {
		return nil
	}
	if s.start > 0 {
		s.end = copy(s.buf, s.buf[s.start:s.end])
		s.start = 0
	}
	for empty := 0; s.end < s.max && !s.eof; {
		n, err := s.r.Read(s.buf[s.end:])
		s.end += n
		switch {
		case errors.Is(err, io.EOF):
			s.eof = true
		case err != nil:
			return err
		case n == 0:
			if empty++; empty >= 100 {
				return io.ErrNoProgress
			}
		default:
			empty = 0
		}
	}
	return nil
}

func (s *splitter) Next() (Chunk, error) {
	if err := s.fill(); err != nil {
		return Chunk{}, err
	}
	avail := s.buf[s.start:s.end]
	if len(avail) == 0 {
		return Chunk{}, io.EOF
	}
	n := s.cut(avail)
	c := Chunk{Offset: s.offset, Data: avail[:n:n]}
	s.start += n
	s.offset += uint64(n) //nolint:gosec // n is a chunk length, never negative
	return c, nil
}
