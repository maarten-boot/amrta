// SPDX-License-Identifier: MIT

package compress

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"
)

func randBytes(n int, seed uint64) []byte {
	r := rand.New(rand.NewPCG(seed, seed))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func text(n int) []byte {
	s := strings.Repeat("amrta backup chunk dedup never-die 0123456789 ", n/46+1)
	r := rand.New(rand.NewPCG(1, 2))
	b := []byte(s[:n])
	for i := 0; i < n; i += 50 { // some variation
		b[i] = byte('a' + r.IntN(26))
	}
	return b
}

func mustComp(t testing.TB, level int) *Compressor {
	t.Helper()
	c, err := NewCompressor(level)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRoundTrip(t *testing.T) {
	c := mustComp(t, DefaultLevel)
	for _, n := range []int{1, 100, 4 << 10, 64 << 10, 1 << 20} {
		src := text(n)
		enc, alg := c.Compress(nil, src)
		if n >= 4<<10 && (alg != Zstd || len(enc) >= len(src)) {
			t.Fatalf("n=%d: alg %v len %d, expected compression", n, alg, len(enc))
		}
		got, err := Decompress(nil, enc, alg, len(src))
		if err != nil || !bytes.Equal(got, src) {
			t.Fatalf("n=%d: round trip failed: %v", n, err)
		}
	}
}

// T-30 → S-3.2: incompressible data stored raw.
func TestIncompressible(t *testing.T) {
	c := mustComp(t, DefaultLevel)
	src := randBytes(64<<10, 3)
	enc, alg := c.Compress([]byte("prefix"), src)
	if alg != None || !bytes.Equal(enc[6:], src) || string(enc[:6]) != "prefix" {
		t.Fatalf("alg %v, len %d", alg, len(enc))
	}
	if out, alg := c.Compress(nil, nil); alg != None || len(out) != 0 {
		t.Fatal("empty input")
	}
}

// Golden: shared-mode block IDs depend on compressed bytes (S-4.6).
// If this fails after a library update, cross-client dedup with data
// written by older versions breaks: decide explicitly before updating.
func TestGolden(t *testing.T) {
	for level, want := range map[int]string{
		1: "01e47cce9d26e6e978a3730048cf497f44882a502b62b93771a9bfbe90fab03c",
		3: "6755b28d8ea0dc6571d0c0f95091fa1024462327ce104821f123613c231e4e5c",
	} {
		c := mustComp(t, level)
		enc, alg := c.Compress(nil, text(256<<10))
		sum := sha256.Sum256(enc)
		if got := hex.EncodeToString(sum[:]); alg != Zstd || got != want {
			t.Errorf("level %d: compressed output changed: alg %v sha256 %s (len %d)", level, alg, got, len(enc))
		}
	}
}

func TestDeterministicConcurrent(t *testing.T) {
	c := mustComp(t, DefaultLevel)
	src := text(200 << 10)
	want, _ := c.Compress(nil, src)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 10 {
				got, _ := c.Compress(nil, src)
				if !bytes.Equal(got, want) {
					t.Error("non-deterministic output")
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestErrors(t *testing.T) {
	for _, l := range []int{0, 23, -1} {
		if _, err := NewCompressor(l); !errors.Is(err, ErrLevel) {
			t.Errorf("level %d: %v", l, err)
		}
	}
	c := mustComp(t, 1)
	if c.Level() != 1 {
		t.Fatal("Level")
	}
	src := text(10 << 10)
	enc, alg := c.Compress(nil, src)
	if _, err := Decompress(nil, enc, alg, len(src)-1); !errors.Is(err, ErrSize) {
		t.Errorf("short size: %v", err)
	}
	if _, err := Decompress(nil, enc, alg, 1<<30); !errors.Is(err, ErrSize) {
		t.Errorf("huge size: %v", err)
	}
	if _, err := Decompress(nil, src, None, len(src)+1); !errors.Is(err, ErrSize) {
		t.Errorf("none size: %v", err)
	}
	if _, err := Decompress(nil, enc, 9, len(src)); !errors.Is(err, ErrAlgorithm) {
		t.Errorf("unknown alg: %v", err)
	}
	bad := bytes.Clone(enc)
	bad[len(bad)/2] ^= 0xff
	if out, err := Decompress(nil, bad, Zstd, len(src)); err == nil && bytes.Equal(out, src) {
		t.Error("corruption not detected")
	}
	for a, want := range map[Algorithm]string{None: "none", Zstd: "zstd", 7: "unknown(7)"} {
		if a.String() != want {
			t.Errorf("%d.String() = %q", a, a.String())
		}
	}
}

func FuzzRoundTrip(f *testing.F) {
	c := mustComp(f, DefaultLevel)
	f.Add([]byte("hello hello hello hello"))
	f.Fuzz(func(t *testing.T, src []byte) {
		enc, alg := c.Compress(nil, src)
		got, err := Decompress(nil, enc, alg, len(src))
		if err != nil || !bytes.Equal(got, src) {
			t.Fatalf("round trip: %v", err)
		}
	})
}

func FuzzDecompress(f *testing.F) {
	c := mustComp(f, DefaultLevel)
	enc, _ := c.Compress(nil, text(5000))
	f.Add(enc, 5000)
	f.Fuzz(func(_ *testing.T, src []byte, size int) {
		_, _ = Decompress(nil, src, Zstd, size) // must not panic or hang
	})
}

func BenchmarkCompress(b *testing.B) {
	c := mustComp(b, DefaultLevel)
	src := text(64 << 10)
	b.SetBytes(int64(len(src)))
	var dst []byte
	for b.Loop() {
		dst, _ = c.Compress(dst[:0], src)
	}
}

// Parallel Compress calls give the same bytes as sequential ones (S-3.4:
// shared-mode IDs depend on them).
func TestConcurrentDeterministic(t *testing.T) {
	c, err := NewCompressor(DefaultLevel)
	if err != nil {
		t.Fatal(err)
	}
	inputs := make([][]byte, 32)
	want := make([][]byte, len(inputs))
	for i := range inputs {
		inputs[i] = bytes.Repeat([]byte(fmt.Sprintf("chunk %d payload ", i)), 2000+i*37)
		want[i], _ = c.Compress(nil, inputs[i])
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for i := range inputs {
				if got, _ := c.Compress(nil, inputs[i]); !bytes.Equal(got, want[i]) {
					t.Errorf("input %d: parallel output differs", i)
				}
			}
		})
	}
	wg.Wait()
}
