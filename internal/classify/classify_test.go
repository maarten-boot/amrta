// SPDX-License-Identifier: MIT

package classify

import (
	"bytes"
	"compress/gzip"
	"math"
	"math/rand/v2"
	"strings"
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
	words := strings.Fields("the quick brown fox jumps over the lazy dog backup chunk " +
		"content defined dedup server client snapshot restore never die amrta")
	r := rand.New(rand.NewPCG(9, 9))
	var b bytes.Buffer
	for b.Len() < n {
		b.WriteString(words[r.IntN(len(words))])
		b.WriteByte(" \n"[r.IntN(10)/9])
	}
	return b.Bytes()[:n]
}

func TestLog2fp(t *testing.T) {
	for i := range 64 {
		if got := log2fp(1 << i); got != uint64(i)<<32 {
			t.Fatalf("log2fp(2^%d) = %x, want exact %x", i, got, uint64(i)<<32)
		}
	}
	for _, x := range []uint64{3, 5, 7, 10, 1000, 65535, 65537, 1<<40 + 12345, math.MaxUint64} {
		got := float64(log2fp(x)) / (1 << 32)
		if want := math.Log2(float64(x)); math.Abs(got-want) > 1e-8 {
			t.Errorf("log2fp(%d) = %.10f, want %.10f", x, got, want)
		}
	}
}

func entropyF(e uint32) float64 { return float64(e) / EntropyScale }

func TestEntropy(t *testing.T) {
	if Entropy(nil) != 0 || Entropy(bytes.Repeat([]byte{7}, 1000)) != 0 {
		t.Fatal("degenerate input must have entropy 0")
	}
	uniform := make([]byte, 256*64)
	for i := range uniform {
		uniform[i] = byte(i)
	}
	if e := Entropy(uniform); e < 8*EntropyScale-1 || e > 8*EntropyScale {
		t.Fatalf("uniform entropy %.6f, want 8", entropyF(e))
	}
	half := append(bytes.Repeat([]byte{0}, 5000), bytes.Repeat([]byte{1}, 5000)...)
	if e := entropyF(Entropy(half)); math.Abs(e-1) > 1e-4 {
		t.Fatalf("two-symbol entropy %.6f, want 1", e)
	}
	// Large n uses the 128-bit path.
	big := randBytes(4<<20, 1)
	if e := entropyF(Entropy(big)); e < 7.99 {
		t.Fatalf("random 4 MiB entropy %.4f", e)
	}
}

// Golden: classification is part of the repository format. Do not update
// without a format version bump.
func TestEntropyGolden(t *testing.T) {
	cases := []struct {
		data []byte
		want uint32
	}{
		{randBytes(SampleSize, 42), 524114},
		{text(SampleSize), 282334},
	}
	for i, c := range cases {
		if got := Entropy(c.data); got != c.want {
			t.Errorf("case %d: Entropy = %d, want %d", i, got, c.want)
		}
	}
}

func gz(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(b)
	_ = w.Close()
	return buf.Bytes()
}

// T-22 → S-2.3: classification by content.
func TestClassify(t *testing.T) {
	gzText := gz(text(1 << 20))
	gzBody := gzText[10:] // gzip without its magic: entropy alone must catch it
	tests := []struct {
		name string
		data []byte
		want Class
	}{
		{"random", randBytes(SampleSize, 1), Compressed},
		{"random-oversized", randBytes(3*SampleSize, 2), Compressed},
		{"text", text(SampleSize), Default},
		{"zeros", make([]byte, SampleSize), Default},
		{"gzip", gzText, Compressed},
		{"deflate-no-magic", gzBody, Compressed},
		{"small-random", randBytes(MinEntropySample-1, 3), Default},
		{"jpeg-magic-small", []byte{0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10}, Compressed},
		{"mp4", append([]byte{0, 0, 0, 0x20}, []byte("ftypisom")...), Compressed},
		{"webp", []byte("RIFF\x00\x00\x00\x00WEBPVP8 "), Compressed},
		{"empty", nil, Default},
		{"text-named-jpg", text(SampleSize), Default}, // names never matter
	}
	for _, tt := range tests {
		if got := Classify(tt.data); got != tt.want {
			t.Errorf("%s: Classify = %v, want %v (entropy %.4f)", tt.name, got, tt.want, entropyF(Entropy(tt.data[:min(len(tt.data), SampleSize)])))
		}
	}
}

func TestClassString(t *testing.T) {
	for c, want := range map[Class]string{Default: "default", Compressed: "compressed", Fixed: "fixed", Invalid: "invalid(0)", 9: "invalid(9)"} {
		if c.String() != want {
			t.Errorf("%d.String() = %q", c, c.String())
		}
	}
}

func FuzzClassify(f *testing.F) {
	f.Add([]byte("hello"))
	f.Add(randBytes(MinEntropySample, 5))
	f.Fuzz(func(t *testing.T, data []byte) {
		c := Classify(data)
		if c != Default && c != Compressed {
			t.Fatalf("Classify returned %v", c)
		}
		if e := Entropy(data); e > 8*EntropyScale {
			t.Fatalf("entropy %d > 8 bits", e)
		}
	})
}

func BenchmarkClassify(b *testing.B) {
	data := randBytes(SampleSize, 6)
	b.SetBytes(SampleSize)
	for b.Loop() {
		Classify(data)
	}
}
