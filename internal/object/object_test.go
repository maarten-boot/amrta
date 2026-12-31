// SPDX-License-Identifier: MIT

package object

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"

	"lukechampine.com/blake3"

	"github.com/maarten-boot/amrta/internal/compress"
	"github.com/maarten-boot/amrta/internal/crypt"
)

var keys = crypt.Derive(crypt.MasterKey{3})

func comp(t *testing.T) *compress.Compressor {
	t.Helper()
	c, err := compress.NewCompressor(compress.DefaultLevel)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// T-141: meta objects round trip compressed and not; ID is stable across seals.
func TestMetaRoundTrip(t *testing.T) {
	c := comp(t)
	for name, b := range map[string][]byte{
		"compressible": bytes.Repeat([]byte("tree entry "), 500),
		"tiny":         []byte("x"),
		"empty":        nil,
	} {
		for _, cc := range []*compress.Compressor{c, nil} {
			id, env := SealMeta(keys, cc, b, nil)
			id2, env2 := SealMeta(keys, cc, b, nil)
			if id != id2 || bytes.Equal(env, env2) {
				t.Fatalf("%s: ID must be stable, envelope random", name)
			}
			got, err := OpenMeta(keys, id, env)
			if err != nil || !bytes.Equal(got, b) {
				t.Fatalf("%s: OpenMeta = %v", name, err)
			}
			h, _ := crypt.ParseHeader(env)
			if name == "compressible" && cc != nil && h.Compression != compress.Zstd {
				t.Fatalf("%s not compressed", name)
			}
		}
	}
}

func TestMetaErrors(t *testing.T) {
	b := bytes.Repeat([]byte("abc"), 1000)
	id, env := SealMeta(keys, comp(t), b, nil)
	if _, err := OpenMeta(keys, crypt.BlockID{1}, env); !errors.Is(err, crypt.ErrAuth) {
		t.Fatalf("wrong id err = %v", err)
	}
	other := crypt.Derive(crypt.MasterKey{4})
	if _, err := OpenMeta(other, id, env); !errors.Is(err, crypt.ErrAuth) {
		t.Fatalf("wrong key err = %v", err)
	}
	// Valid envelope whose plaintext does not hash to the ID.
	sum := sha256.Sum256(b)
	badID, badEnv := keys.SealMeta(sum, []byte("other"), compress.None)
	if _, err := OpenMeta(keys, badID, badEnv); !errors.Is(err, crypt.ErrID) {
		t.Fatalf("content/ID mismatch err = %v", err)
	}
	// Bad length prefix.
	for _, payload := range [][]byte{{0x80}, binary.AppendUvarint(nil, compress.MaxSize+1)} {
		pid, penv := keys.SealMeta(sum, payload, compress.Zstd)
		if _, err := OpenMeta(keys, pid, penv); !errors.Is(err, crypt.ErrFormat) {
			t.Fatalf("prefix %x err = %v", payload, err)
		}
	}
	// Prefix claims a different length.
	pid, penv := keys.SealMeta(sum, append(binary.AppendUvarint(nil, 5), 0x28, 0xb5), compress.Zstd)
	if _, err := OpenMeta(keys, pid, penv); err == nil {
		t.Fatal("bad zstd accepted")
	}
}

func TestPlainID(t *testing.T) {
	if PlainID([]byte("x")) != blake3.Sum256([]byte("x")) {
		t.Fatal("PlainID")
	}
}
