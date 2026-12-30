// SPDX-License-Identifier: MIT

package hash

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

// T-24 → S-2.5: reference vectors (FIPS 180-2, BLAKE3 spec test vectors).
func TestSumVectors(t *testing.T) {
	tests := []struct {
		in, sha, b3 string
	}{
		{
			"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			"af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
		},
		{
			"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
			"6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
		},
	}
	for _, tt := range tests {
		k := Sum([]byte(tt.in))
		if got := hex.EncodeToString(k.SHA256[:]); got != tt.sha {
			t.Errorf("SHA256(%q) = %s, want %s", tt.in, got, tt.sha)
		}
		if got := hex.EncodeToString(k.BLAKE3[:]); got != tt.b3 {
			t.Errorf("BLAKE3(%q) = %s, want %s", tt.in, got, tt.b3)
		}
		if k.Len != uint64(len(tt.in)) {
			t.Errorf("Len = %d, want %d", k.Len, len(tt.in))
		}
	}
}

func randBytes(n int, seed uint64) []byte {
	r := rand.New(rand.NewPCG(seed, seed))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func TestHasherMatchesSum(t *testing.T) {
	data := randBytes(1<<20+17, 1)
	h := New()
	for off := 0; off < len(data); {
		n := min(len(data)-off, 1+off%7919)
		_, _ = h.Write(data[off : off+n])
		off += n
	}
	if got, want := h.Key(), Sum(data); got != want {
		t.Fatalf("streaming key %v != Sum %v", got, want)
	}
	h.Reset()
	if got, want := h.Key(), Sum(nil); got != want {
		t.Fatalf("after Reset %v != empty %v", got, want)
	}
}

func TestBinaryRoundTrip(t *testing.T) {
	k := Sum(randBytes(1000, 2))
	b, err := k.MarshalBinary()
	if err != nil || len(b) != KeySize {
		t.Fatalf("MarshalBinary: len %d err %v", len(b), err)
	}
	var k2 Key
	if err := k2.UnmarshalBinary(b); err != nil || k2 != k {
		t.Fatalf("round trip: %v %v", k2, err)
	}
	if err := k2.UnmarshalBinary(b[:10]); !errors.Is(err, ErrKeySize) {
		t.Fatalf("short input: err %v", err)
	}
}

func TestStringRoundTrip(t *testing.T) {
	k := Sum([]byte("hello"))
	k2, err := ParseKey(k.String())
	if err != nil || k2 != k {
		t.Fatalf("ParseKey(String()) = %v, %v", k2, err)
	}
	s := k.String()
	for _, bad := range []string{"", "a:b", s + ":1", s[:10] + "zz" + s[12:], s + "x", s[:len(s)-1] + "-1", strings.ToUpper(s), s[:len(s)-1] + "01"} {
		if _, err := ParseKey(bad); !errors.Is(err, ErrKeyFormat) {
			t.Errorf("ParseKey(%q) err = %v, want ErrKeyFormat", bad, err)
		}
	}
}

func TestCompare(t *testing.T) {
	a, b := Sum([]byte("a")), Sum([]byte("b"))
	if a2 := a; a.Compare(a2) != 0 || !a.Equal(a2) || a.Equal(b) {
		t.Fatal("self compare")
	}
	if a.Compare(b) != -b.Compare(a) || a.Compare(b) == 0 {
		t.Fatal("antisymmetry")
	}
	c := a
	c.Len++
	if a.Compare(c) != -1 || c.Compare(a) != 1 {
		t.Fatal("length tie-break")
	}
	d := a
	d.BLAKE3[0] ^= 0xff
	if a.Compare(d) == 0 {
		t.Fatal("blake3 tie-break")
	}
	if !(Key{}).IsZero() || a.IsZero() {
		t.Fatal("IsZero")
	}
	if a2 := Sum([]byte("a")); !bytes.Equal(a.SHA256[:], a2.SHA256[:]) {
		t.Fatal("deterministic")
	}
}

func FuzzParseKey(f *testing.F) {
	f.Add(Sum([]byte("x")).String())
	f.Add("::")
	f.Fuzz(func(t *testing.T, s string) {
		k, err := ParseKey(s)
		if err == nil && k.String() != s {
			t.Fatalf("accepted %q but String() = %q", s, k.String())
		}
	})
}

func BenchmarkSum(b *testing.B) {
	for _, n := range []int{4 << 10, 64 << 10, 1 << 20} {
		data := randBytes(n, 3)
		b.Run(fmt.Sprintf("%dKiB", n>>10), func(b *testing.B) {
			b.SetBytes(int64(n))
			for b.Loop() {
				Sum(data)
			}
		})
	}
}
