// SPDX-License-Identifier: MIT

package chunker

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"testing"
	"testing/iotest"
)

func randBytes(n int, seed uint64) []byte {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	b := make([]byte, n)
	for i := 0; i < n; i += 8 {
		var w [8]byte
		binary.LittleEndian.PutUint64(w[:], r.Uint64())
		copy(b[i:], w[:])
	}
	return b
}

func split(t testing.TB, s Splitter) [][]byte {
	t.Helper()
	var out [][]byte
	var off uint64
	for {
		c, err := s.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		if c.Offset != off {
			t.Fatalf("offset %d, want %d", c.Offset, off)
		}
		off += uint64(len(c.Data))
		out = append(out, bytes.Clone(c.Data))
	}
}

func cdc(t testing.TB, r io.Reader, p Params) [][]byte {
	t.Helper()
	s, err := New(r, p)
	if err != nil {
		t.Fatal(err)
	}
	return split(t, s)
}

func lengths(chunks [][]byte) []int {
	l := make([]int, len(chunks))
	for i, c := range chunks {
		l[i] = len(c)
	}
	return l
}

func checkInvariants(t testing.TB, data []byte, chunks [][]byte, minSize, maxSize int) {
	t.Helper()
	if !bytes.Equal(bytes.Join(chunks, nil), data) {
		t.Fatal("chunks do not reassemble to input")
	}
	for i, c := range chunks {
		last := i == len(chunks)-1
		if len(c) > maxSize || len(c) == 0 || (!last && len(c) < minSize) {
			t.Fatalf("chunk %d/%d size %d outside [%d, %d]", i, len(chunks), len(c), minSize, maxSize)
		}
	}
}

// T-21 → S-2.1: size bounds, reassembly, average near target.
func TestBoundsAndAverage(t *testing.T) {
	data := randBytes(16<<20, 1)
	for _, p := range []Params{DefaultParams, CompressedParams} {
		chunks := cdc(t, bytes.NewReader(data), p)
		checkInvariants(t, data, chunks, p.Min, p.Max)
		avg := len(data) / len(chunks)
		if avg < p.Avg/2 || avg > p.Avg*2 {
			t.Errorf("params %+v: average chunk %d far from %d", p, avg, p.Avg)
		}
		t.Logf("params %+v: %d chunks, average %d", p, len(chunks), avg)
	}
}

// T-21 → S-2.1: boundaries do not depend on how the reader delivers data.
func TestReaderIndependence(t *testing.T) {
	data := randBytes(2<<20, 2)
	want := lengths(cdc(t, bytes.NewReader(data), DefaultParams))
	for name, r := range map[string]io.Reader{
		"onebyte": iotest.OneByteReader(bytes.NewReader(data)),
		"half":    iotest.HalfReader(bytes.NewReader(data)),
		"dataerr": iotest.DataErrReader(bytes.NewReader(data)),
	} {
		got := lengths(cdc(t, r, DefaultParams))
		if len(got) != len(want) {
			t.Fatalf("%s: %d chunks, want %d", name, len(got), len(want))
		}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("%s: chunk %d len %d, want %d", name, i, got[i], want[i])
			}
		}
	}
}

// reused returns the fraction of b's bytes that sit in chunks also present in a.
func reused(a, b [][]byte) float64 {
	seen := map[[32]byte]bool{}
	for _, c := range a {
		seen[sha256.Sum256(c)] = true
	}
	var same, total int
	for _, c := range b {
		total += len(c)
		if seen[sha256.Sum256(c)] {
			same += len(c)
		}
	}
	return float64(same) / float64(total)
}

// T-20 → S-2.1: an edit only disturbs nearby chunks.
func TestShiftResistance(t *testing.T) {
	data := randBytes(10<<20, 3)
	base := cdc(t, bytes.NewReader(data), DefaultParams)
	edits := map[string][]byte{
		"insert-start":  append([]byte{0x42}, data...),
		"delete-start":  data[1:],
		"insert-middle": append(append(bytes.Clone(data[:5<<20]), "hello"...), data[5<<20:]...),
	}
	for name, d := range edits {
		if r := reused(base, cdc(t, bytes.NewReader(d), DefaultParams)); r < 0.95 {
			t.Errorf("%s: only %.1f%% reused, want >= 95%%", name, 100*r)
		}
	}
	// Fixed-size chunking loses everything on a 1-byte insert: documents why CDC is default.
	fs, _ := NewFixed(bytes.NewReader(data), 16<<10)
	fs2, _ := NewFixed(bytes.NewReader(edits["insert-start"]), 16<<10)
	if r := reused(split(t, fs), split(t, fs2)); r > 0.01 {
		t.Errorf("fixed chunking unexpectedly reused %.1f%%", 100*r)
	}
}

// Golden values: the cut rule is part of the repository format (S-2.4).
// If this test fails, existing repositories would stop deduplicating.
// Do NOT update the constants without a format version bump.
func TestGolden(t *testing.T) {
	h := sha256.New()
	for _, g := range gear {
		_ = binary.Write(h, binary.BigEndian, g)
	}
	const gearWant = "61b1725f71a850b150f5e0aaec84e788c3dce708cba6141af83ec575be2ac1da"
	if got := hex.EncodeToString(h.Sum(nil)); got != gearWant {
		t.Errorf("gear table hash = %s, want %s", got, gearWant)
	}
	for _, tc := range []struct {
		p    Params
		want string
	}{
		{DefaultParams, "f3a7dd16f815b2dfff446b854d8ae28e3462725d6db8a3b5c92451aae4d60e91"},
		{CompressedParams, "5d1f673c37ef15da4e225f2ba7cd9d1adca20dded588d4d6a54537facfd21551"},
	} {
		h := sha256.New()
		for _, n := range lengths(cdc(t, bytes.NewReader(randBytes(8<<20, 42)), tc.p)) {
			_ = binary.Write(h, binary.BigEndian, uint32(n))
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != tc.want {
			t.Errorf("params %+v: boundary hash = %s, want %s", tc.p, got, tc.want)
		}
	}
}

func TestFixed(t *testing.T) {
	data := randBytes(100_000, 4)
	s, err := NewFixed(bytes.NewReader(data), 4096)
	if err != nil {
		t.Fatal(err)
	}
	chunks := split(t, s)
	checkInvariants(t, data, chunks, 4096, 4096)
	if len(chunks) != 25 || len(chunks[24]) != 100_000-24*4096 {
		t.Fatalf("got %d chunks, last %d", len(chunks), len(chunks[len(chunks)-1]))
	}
	if _, err := NewFixed(nil, 1); !errors.Is(err, ErrParams) {
		t.Fatalf("NewFixed(1) err = %v", err)
	}
}

// T-25 → S-2.7: empty input gives no chunks; tiny input one chunk.
func TestSmallInputs(t *testing.T) {
	if c := cdc(t, bytes.NewReader(nil), DefaultParams); len(c) != 0 {
		t.Fatalf("empty: %d chunks", len(c))
	}
	for _, n := range []int{1, 100, DefaultParams.Min, DefaultParams.Min + 1} {
		data := randBytes(n, 5)
		c := cdc(t, bytes.NewReader(data), DefaultParams)
		if n <= DefaultParams.Min && len(c) != 1 {
			t.Fatalf("size %d: %d chunks, want 1", n, len(c))
		}
		checkInvariants(t, data, c, DefaultParams.Min, DefaultParams.Max)
	}
}

func TestValidate(t *testing.T) {
	bad := []Params{
		{Min: 10, Avg: 16 << 10, Max: 64 << 10},
		{Min: 4 << 10, Avg: 16 << 10, Max: 128 << 20},
		{Min: 16 << 10, Avg: 16 << 10, Max: 64 << 10},
		{Min: 4 << 10, Avg: 12 << 10, Max: 64 << 10},
		{Min: 4 << 10, Avg: 64 << 10, Max: 32 << 10},
	}
	for _, p := range bad {
		if _, err := New(nil, p); !errors.Is(err, ErrParams) {
			t.Errorf("%+v: err = %v, want ErrParams", p, err)
		}
	}
	for _, p := range []Params{DefaultParams, CompressedParams, {Min: 64, Avg: 256, Max: 1024}} {
		if err := p.Validate(); err != nil {
			t.Errorf("%+v: %v", p, err)
		}
	}
}

type errReader struct{ n int }

func (e *errReader) Read(p []byte) (int, error) {
	if e.n <= 0 {
		return 0, errors.New("boom")
	}
	n := min(len(p), e.n)
	e.n -= n
	return n, nil
}

type stuckReader struct{}

func (stuckReader) Read([]byte) (int, error) { return 0, nil }

func TestReaderErrors(t *testing.T) {
	s, _ := New(&errReader{n: 200 << 10}, DefaultParams)
	var err error
	for err == nil {
		_, err = s.Next()
	}
	if err.Error() != "boom" {
		t.Fatalf("err = %v, want boom", err)
	}
	s, _ = New(stuckReader{}, DefaultParams)
	if _, err := s.Next(); !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("stuck reader err = %v", err)
	}
}

func FuzzChunker(f *testing.F) {
	f.Add([]byte("hello world"), uint8(0))
	f.Add(randBytes(5000, 6), uint8(3))
	small := Params{Min: 64, Avg: 256, Max: 1024}
	f.Fuzz(func(t *testing.T, data []byte, readSize uint8) {
		var r io.Reader = bytes.NewReader(data)
		if readSize%2 == 1 {
			r = iotest.OneByteReader(r)
		}
		c := cdc(t, r, small)
		checkInvariants(t, data, c, small.Min, small.Max)
		// Same result as reading in one go.
		ref := lengths(cdc(t, bytes.NewReader(data), small))
		if got := lengths(c); len(got) != len(ref) {
			t.Fatalf("reader-dependent boundaries")
		}
	})
}

func BenchmarkCDC(b *testing.B) {
	data := randBytes(32<<20, 7)
	for name, p := range map[string]Params{"default": DefaultParams, "compressed": CompressedParams} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				s, _ := New(bytes.NewReader(data), p)
				for {
					if _, err := s.Next(); err != nil {
						break
					}
				}
			}
		})
	}
}

// Reusing a (dirty) buffer gives the same chunks as a fresh one.
func TestNewBuffered(t *testing.T) {
	data := randBytes(1<<20, 11)
	want := lengths(cdc(t, bytes.NewReader(data), DefaultParams))
	buf := bytes.Repeat([]byte{0xAA}, BufferSize(DefaultParams.Max))
	for range 2 {
		s, err := NewBuffered(bytes.NewReader(data), DefaultParams, buf)
		if err != nil {
			t.Fatal(err)
		}
		var got []int
		for {
			c, err := s.Next()
			if err != nil {
				break
			}
			got = append(got, len(c.Data))
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatal("buffered splitter cuts differently")
		}
	}
	if _, err := NewBuffered(bytes.NewReader(nil), Params{}, buf); err == nil {
		t.Fatal("bad params accepted")
	}
	s, _ := NewBuffered(bytes.NewReader(data), DefaultParams, make([]byte, 10)) // too small: allocates
	if c, err := s.Next(); err != nil || len(c.Data) == 0 {
		t.Fatal(err)
	}
}
