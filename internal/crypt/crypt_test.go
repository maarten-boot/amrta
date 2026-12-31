// SPDX-License-Identifier: MIT

package crypt

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/maarten-boot/amrta/internal/compress"
	"github.com/maarten-boot/amrta/internal/hash"
)

func fixedMK() MasterKey {
	var mk MasterKey
	for i := range mk {
		mk[i] = byte(i)
	}
	return mk
}

func randMK(t testing.TB) MasterKey {
	t.Helper()
	mk, err := NewMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	return mk
}

// Golden: derivation labels and ID rules are repository format (ADR-0004).
func TestGolden(t *testing.T) {
	k := Derive(fixedMK())
	ck := hash.Sum([]byte("abc"))
	_, shared := SealShared(ck, nil, []byte("payload"), compress.None)
	got := map[string]string{
		"pubkey":   hex.EncodeToString(k.PublicKey()),
		"fullID":   k.FullID(ck).String(),
		"metaID":   k.MetaID(sha256.Sum256([]byte("meta"))).String(),
		"sharedID": SharedID(shared).String(),
	}
	want := map[string]string{
		"pubkey":   "bb6f38ba97d3028a4f012d4d7de519afeb261a7d1c6bd5213957ef6524b7ad5c",
		"fullID":   "2553e31226c89419fb3b20e5425a857c154dc6253812975ce322f83bb80782d9",
		"metaID":   "c599805f99e5429e20752fbfee7cc38dcbdab4c486a937cd69520a67a290b1d3",
		"sharedID": "470488ed67508e6f17f44f8f74eb4af9f695e3e3b5c144a1e116c7fd5a78c7bc",
	}
	for name := range want {
		if got[name] != want[name] {
			t.Errorf("%s = %s, want %s", name, got[name], want[name])
		}
	}
}

func TestDerive(t *testing.T) {
	mk := randMK(t)
	a, b := Derive(mk), Derive(mk)
	if !bytes.Equal(a.data, b.data) || !bytes.Equal(a.PublicKey(), b.PublicKey()) {
		t.Fatal("derivation not deterministic")
	}
	keys := [][]byte{a.data, a.id, a.meta, a.identity.Seed()}
	for i := range keys {
		for j := i + 1; j < len(keys); j++ {
			if bytes.Equal(keys[i], keys[j]) {
				t.Fatalf("subkeys %d and %d equal", i, j)
			}
		}
	}
	if c := Derive(randMK(t)); bytes.Equal(c.data, a.data) {
		t.Fatal("different master keys gave same subkey")
	}
	a.Wipe()
	if !bytes.Equal(a.data, make([]byte, KeySize)) {
		t.Fatal("Wipe")
	}
	mk.Wipe()
	if mk != (MasterKey{}) {
		t.Fatal("MasterKey.Wipe")
	}
}

func TestFullRoundTrip(t *testing.T) {
	k := Derive(randMK(t))
	data := []byte("private chunk data")
	ck := hash.Sum(data)
	id1, env1 := k.SealFull(ck, data, compress.None)
	id2, env2 := k.SealFull(ck, data, compress.None)
	if id1 != id2 {
		t.Fatal("same content must give same full-mode ID (client dedup)")
	}
	if bytes.Equal(env1, env2) {
		t.Fatal("random nonce: envelopes must differ")
	}
	if len(env1) != len(data)+Overhead {
		t.Fatalf("envelope len %d, want %d", len(env1), len(data)+Overhead)
	}
	p, comp, err := k.Open(id1, env1)
	if err != nil || !bytes.Equal(p, data) || comp != compress.None {
		t.Fatalf("Open: %v", err)
	}
}

// T-40 → S-4.1: full mode IDs differ per client.
func TestFullIDsPerClient(t *testing.T) {
	ck := hash.Sum([]byte("same file"))
	a, b := Derive(randMK(t)), Derive(randMK(t))
	if a.FullID(ck) == b.FullID(ck) {
		t.Fatal("two clients produced the same full-mode ID")
	}
	id, env := a.SealFull(ck, []byte("same file"), compress.None)
	if _, _, err := b.Open(id, env); !errors.Is(err, ErrAuth) {
		t.Fatalf("other client opened full envelope: %v", err)
	}
}

// T-45 → S-4.7 / ADR-0004 A-4: tampering and block swapping detected.
func TestFullTamper(t *testing.T) {
	k := Derive(randMK(t))
	idA, envA := k.SealFull(hash.Sum([]byte("A")), []byte("A"), compress.None)
	idB, envB := k.SealFull(hash.Sum([]byte("B")), []byte("B"), compress.None)
	if _, _, err := k.Open(idA, envB); !errors.Is(err, ErrAuth) {
		t.Fatalf("swapped block accepted: %v", err)
	}
	_ = idB
	for i := range envA {
		bad := bytes.Clone(envA)
		bad[i] ^= 0x01
		if _, _, err := k.Open(idA, bad); err == nil {
			t.Fatalf("flip at byte %d not detected", i)
		}
	}
}

func TestMeta(t *testing.T) {
	k := Derive(randMK(t))
	obj := []byte("tree object")
	sum := sha256.Sum256(obj)
	id, env := k.SealMeta(sum, obj, compress.None)
	p, _, err := k.Open(id, env)
	if err != nil || !bytes.Equal(p, obj) {
		t.Fatalf("meta round trip: %v", err)
	}
	if id == k.FullID(hash.Sum(obj)) {
		t.Fatal("meta and full IDs must be separated")
	}
	if _, _, err := k.Open(k.FullID(hash.Sum(obj)), env); !errors.Is(err, ErrAuth) {
		t.Fatal("meta envelope opened under wrong ID")
	}
}

// T-41 → S-4.1: shared mode is deterministic and client-independent.
func TestSharedDeterministic(t *testing.T) {
	data := []byte("/usr/bin/ls contents")
	ck := hash.Sum(data)
	id1, env1 := SealShared(ck, nil, data, compress.None)
	id2, env2 := SealShared(ck, nil, data, compress.None)
	if id1 != id2 || !bytes.Equal(env1, env2) {
		t.Fatal("shared envelopes differ for identical input")
	}
	gs := bytes.Repeat([]byte{7}, 32)
	id3, _ := SealShared(ck, gs, data, compress.None)
	if id3 == id1 {
		t.Fatal("group secret must change the shared ID")
	}
	p, comp, err := OpenShared(ck, nil, id1, env1)
	if err != nil || !bytes.Equal(p, data) || comp != compress.None {
		t.Fatalf("OpenShared: %v", err)
	}
	if _, _, err := OpenShared(ck, gs, id1, env1); !errors.Is(err, ErrAuth) {
		t.Fatalf("wrong group secret: %v", err)
	}
	if _, _, err := OpenShared(hash.Sum([]byte("other")), nil, id1, env1); !errors.Is(err, ErrAuth) {
		t.Fatalf("wrong content key: %v", err)
	}
}

// T-44 → S-4.6: server rejects uploads whose ID does not match.
func TestVerifyShared(t *testing.T) {
	data := []byte("shared")
	id, env := SealShared(hash.Sum(data), nil, data, compress.Zstd)
	if err := VerifyShared(id, env); err != nil {
		t.Fatal(err)
	}
	bad := bytes.Clone(env)
	bad[len(bad)-1] ^= 1
	if err := VerifyShared(id, bad); !errors.Is(err, ErrID) {
		t.Fatalf("poisoned upload: %v", err)
	}
	k := Derive(randMK(t))
	fid, fenv := k.SealFull(hash.Sum(data), data, compress.None)
	if err := VerifyShared(fid, fenv); !errors.Is(err, ErrFormat) {
		t.Fatalf("full envelope as shared: %v", err)
	}
	if _, _, err := k.Open(id, env); !errors.Is(err, ErrFormat) {
		t.Fatalf("Open on shared: %v", err)
	}
	if _, comp, err := OpenShared(hash.Sum(data), nil, id, env); err != nil || comp != compress.Zstd {
		t.Fatalf("compression flag: %v %v", comp, err)
	}
}

func TestParseHeader(t *testing.T) {
	k := Derive(randMK(t))
	_, env := k.SealFull(hash.Sum(nil), nil, compress.None)
	if h, err := ParseHeader(env); err != nil || h.Mode != Full {
		t.Fatalf("valid header: %v %v", h, err)
	}
	cases := map[string]func([]byte){
		"magic":    func(b []byte) { b[0] = 'X' },
		"version":  func(b []byte) { b[2] = 2 },
		"mode0":    func(b []byte) { b[3] = 0 },
		"mode9":    func(b []byte) { b[3] = 9 },
		"comp":     func(b []byte) { b[4] = 5 },
		"aead":     func(b []byte) { b[5] = 2 },
		"reserved": func(b []byte) { b[7] = 1 },
	}
	for name, mut := range cases {
		b := bytes.Clone(env)
		mut(b)
		if _, err := ParseHeader(b); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: err %v", name, err)
		}
	}
	if _, err := ParseHeader(env[:Overhead-1]); !errors.Is(err, ErrFormat) {
		t.Error("short envelope")
	}
	for m, s := range map[Mode]string{Full: "full", Shared: "shared", Meta: "meta", 0: "unknown(0)"} {
		if m.String() != s {
			t.Errorf("Mode(%d).String() = %q", m, m.String())
		}
	}
}

var fastArgon = Argon2Params{Time: 1, MemoryKiB: 64, Threads: 1}

// T-46 → S-4.8: passphrase and recovery unlock; wrong secrets rejected.
func TestKeyFile(t *testing.T) {
	mk := randMK(t)
	kf := NewKeyFile()
	if err := kf.AddPassphrase(mk, []byte("correct horse"), fastArgon); err != nil {
		t.Fatal(err)
	}
	rec, err := kf.AddRecovery(mk)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := kf.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	kf2, err := UnmarshalKeyFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := kf2.Unlock([]byte("correct horse")); err != nil || got != mk {
		t.Fatalf("Unlock: %v", err)
	}
	if _, err := kf2.Unlock([]byte("wrong")); !errors.Is(err, ErrAuth) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	if got, err := kf2.UnlockRecovery(rec); err != nil || got != mk {
		t.Fatalf("UnlockRecovery: %v", err)
	}
	loose := strings.ToLower(strings.ReplaceAll(rec, "-", " "))
	if got, err := kf2.UnlockRecovery(loose); err != nil || got != mk {
		t.Fatalf("recovery with spaces/lowercase: %v", err)
	}
	typo := []byte(rec)
	if typo[0] == 'A' {
		typo[0] = 'B'
	} else {
		typo[0] = 'A'
	}
	if _, err := kf2.UnlockRecovery(string(typo)); !errors.Is(err, ErrRecoveryKey) {
		t.Fatalf("typo: %v", err)
	}
	other, _ := NewKeyFile().AddRecovery(mk)
	if _, err := kf2.UnlockRecovery(other); !errors.Is(err, ErrAuth) {
		t.Fatalf("other recovery key: %v", err)
	}
	// Deterministic encoding: same struct, same bytes.
	if raw2, _ := kf2.Marshal(); !bytes.Equal(raw, raw2) {
		t.Fatal("key file encoding not deterministic")
	}
}

func TestKeyFileTamper(t *testing.T) {
	mk := randMK(t)
	kf := NewKeyFile()
	_ = kf.AddPassphrase(mk, []byte("pw"), fastArgon)
	kf.Slots[0].Params.Salt[0] ^= 1 // params are bound via AAD
	if _, err := kf.Unlock([]byte("pw")); !errors.Is(err, ErrAuth) {
		t.Fatalf("tampered salt: %v", err)
	}
	kf.Slots[0].Params.Salt[0] ^= 1
	kf.Slots[0].Wrapped[0] ^= 1
	if _, err := kf.Unlock([]byte("pw")); !errors.Is(err, ErrAuth) {
		t.Fatalf("tampered wrap: %v", err)
	}
	kf.Slots[0].Wrapped[0] ^= 1
	kf.Slots[0].Params.Argon2.MemoryKiB = 1 << 30 // DoS attempt
	if _, err := kf.Unlock([]byte("pw")); !errors.Is(err, ErrFormat) {
		t.Fatalf("huge argon params: %v", err)
	}
	if _, err := NewKeyFile().Unlock([]byte("pw")); !errors.Is(err, ErrNoSlot) {
		t.Fatalf("no slot: %v", err)
	}
	if _, err := kf.UnlockRecovery("AAAA"); !errors.Is(err, ErrRecoveryKey) {
		t.Fatalf("short recovery: %v", err)
	}
	rec, _ := NewKeyFile().AddRecovery(mk)
	if _, err := kf.UnlockRecovery(rec); !errors.Is(err, ErrNoSlot) {
		t.Fatalf("no recovery slot: %v", err)
	}
}

func TestKeyFileValidation(t *testing.T) {
	mk := randMK(t)
	if err := NewKeyFile().AddPassphrase(mk, nil, fastArgon); err == nil {
		t.Error("empty passphrase accepted")
	}
	for _, p := range []Argon2Params{{0, 64, 1}, {1, 4, 1}, {1, 64, 0}, {100, 64, 1}, {1, 5 << 20, 1}} {
		if err := NewKeyFile().AddPassphrase(mk, []byte("x"), p); !errors.Is(err, ErrFormat) {
			t.Errorf("params %+v accepted", p)
		}
	}
	if err := DefaultArgon2.Validate(); err != nil {
		t.Error(err)
	}
	enc := func(kf *KeyFile) []byte { b, _ := encMode.Marshal(kf); return b }
	bad := [][]byte{
		nil,
		[]byte("garbage"),
		enc(&KeyFile{Version: 2, Slots: []slot{{}}}),
		enc(&KeyFile{Version: 1}),
		enc(&KeyFile{Version: 1, Slots: []slot{{Params: slotParams{Kind: 9}}}}),
		make([]byte, maxKeyFileSize+1),
	}
	for i, b := range bad {
		if _, err := UnmarshalKeyFile(b); !errors.Is(err, ErrFormat) {
			t.Errorf("case %d: err %v", i, err)
		}
	}
	kf := &KeyFile{Version: 1, Slots: []slot{{Params: slotParams{Kind: slotPassphrase, Salt: make([]byte, 3), Argon2: fastArgon}}}}
	if _, err := kf.Unlock([]byte("x")); !errors.Is(err, ErrFormat) {
		t.Errorf("short salt: %v", err)
	}
	kf = &KeyFile{Version: 1, Slots: []slot{{Params: slotParams{Kind: slotRecovery}, Nonce: []byte{1}}}}
	rec, _ := NewKeyFile().AddRecovery(mk)
	if _, err := kf.UnlockRecovery(rec); !errors.Is(err, ErrAuth) {
		t.Errorf("malformed slot: %v", err)
	}
}

func FuzzOpen(f *testing.F) {
	k := Derive(fixedMK())
	id, env := k.SealFull(hash.Sum([]byte("x")), []byte("x"), compress.None)
	f.Add(env, id[:])
	f.Fuzz(func(_ *testing.T, env, idb []byte) {
		var id BlockID
		copy(id[:], idb)
		_, _, _ = k.Open(id, env)
		_, _, _ = OpenShared(hash.Key{}, nil, id, env)
		_ = VerifyShared(id, env)
	})
}

func FuzzUnmarshalKeyFile(f *testing.F) {
	kf := NewKeyFile()
	_ = kf.AddPassphrase(fixedMK(), []byte("pw"), fastArgon)
	b, _ := kf.Marshal()
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		kf, err := UnmarshalKeyFile(b)
		if err != nil {
			return
		}
		if _, err := kf.Marshal(); err != nil {
			t.Fatal(err)
		}
	})
}

func BenchmarkUnlockDefault(b *testing.B) {
	mk, _ := NewMasterKey()
	kf := NewKeyFile()
	_ = kf.AddPassphrase(mk, []byte("pw"), DefaultArgon2)
	for b.Loop() {
		_, _ = kf.Unlock([]byte("pw"))
	}
}

func BenchmarkSealFull64K(b *testing.B) {
	k := Derive(fixedMK())
	data := make([]byte, 64<<10)
	ck := hash.Sum(data)
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		k.SealFull(ck, data, compress.None)
	}
}

// T-130: append-style APIs keep dst's prefix, match the allocating forms and
// reuse the buffer (I-3).
func TestAppendAPIs(t *testing.T) {
	k := Derive(fixedMK())
	data := []byte("append me")
	ck := hash.Sum(data)
	prefix := []byte("PFX")

	buf := make([]byte, 0, 256)
	buf = append(buf, prefix...)
	id, out := k.SealFullTo(buf, ck, data, compress.None)
	if !bytes.Equal(out[:3], prefix) || &out[0] != &buf[:1][0] {
		t.Fatal("SealFullTo did not append in place")
	}
	got, _, err := k.OpenTo([]byte("X"), id, out[3:])
	if err != nil || string(got) != "X"+string(data) {
		t.Fatalf("OpenTo = %q, %v", got, err)
	}

	mid, menv := k.SealMetaTo(append([]byte(nil), prefix...), sha256.Sum256(data), data, compress.None)
	if p, _, err := k.Open(mid, menv[3:]); err != nil || !bytes.Equal(p, data) {
		t.Fatalf("SealMetaTo round trip: %v", err)
	}

	sid1, senv1 := SealShared(ck, nil, data, compress.None)
	sid2, senv2 := SealSharedTo(append([]byte(nil), prefix...), ck, nil, data, compress.None)
	if sid1 != sid2 || !bytes.Equal(senv1, senv2[3:]) {
		t.Fatal("SealSharedTo differs from SealShared")
	}
	p, _, err := OpenSharedTo(append([]byte(nil), prefix...), ck, nil, sid2, senv2[3:])
	if err != nil || !bytes.Equal(p, append(append([]byte(nil), prefix...), data...)) {
		t.Fatalf("OpenSharedTo = %q, %v", p, err)
	}

	bad := bytes.Clone(out[3:])
	bad[len(bad)-1] ^= 1
	if _, _, err := k.OpenTo(nil, id, bad); !errors.Is(err, ErrAuth) {
		t.Fatalf("tampered OpenTo err = %v", err)
	}
	if _, _, err := OpenSharedTo(nil, ck, nil, sid1, bad); err == nil {
		t.Fatal("OpenSharedTo accepted wrong envelope")
	}

	big := make([]byte, 0, 64<<10+Overhead)
	allocs := testing.AllocsPerRun(50, func() { _, _ = k.SealFullTo(big[:0], ck, data, compress.None) })
	plain := testing.AllocsPerRun(50, func() { _, _ = k.SealFull(ck, data, compress.None) })
	if allocs >= plain {
		t.Fatalf("SealFullTo allocs %.0f, SealFull %.0f: no saving", allocs, plain)
	}
}

func BenchmarkSealFullTo64K(b *testing.B) {
	k := Derive(fixedMK())
	data := make([]byte, 64<<10)
	ck := hash.Sum(data)
	buf := make([]byte, 0, len(data)+Overhead)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		k.SealFullTo(buf[:0], ck, data, compress.None)
	}
}
