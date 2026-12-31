// SPDX-License-Identifier: MIT

package crypt

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/crypto/argon2"
)

// Argon2Params configure passphrase hashing (Argon2id).
type Argon2Params struct {
	Time      uint32 `cbor:"1,keyasint"`
	MemoryKiB uint32 `cbor:"2,keyasint"`
	Threads   uint8  `cbor:"3,keyasint"`
}

// DefaultArgon2 is the RFC 9106 second recommended profile (ADR-0004 A-1).
var DefaultArgon2 = Argon2Params{Time: 3, MemoryKiB: 64 << 10, Threads: 4}

// Bounds enforced when reading a key file, so a crafted file can't make
// unlocking exhaust memory or CPU.
const (
	maxArgonTime   = 64
	maxArgonMemKiB = 4 << 20 // 4 GiB
	minArgonMemKiB = 8       // Argon2 minimum is 8*threads KiB; checked below
)

// Validate checks p is within safe bounds.
func (p Argon2Params) Validate() error {
	if p.Time < 1 || p.Time > maxArgonTime || p.Threads < 1 ||
		p.MemoryKiB < minArgonMemKiB*uint32(p.Threads) || p.MemoryKiB > maxArgonMemKiB {
		return fmt.Errorf("%w: argon2 params %+v out of range", ErrFormat, p)
	}
	return nil
}

// Slot kinds. Stored on disk: never renumber.
const (
	slotPassphrase = 1
	slotRecovery   = 2
)

const (
	keyFileVersion = 1
	saltSize       = 16
	slotAAD        = "amrta/v1/keyslot"
)

type slotParams struct {
	Kind   uint8        `cbor:"1,keyasint"`
	Salt   []byte       `cbor:"2,keyasint,omitempty"`
	Argon2 Argon2Params `cbor:"3,keyasint,omitempty"`
}

type slot struct {
	Params  slotParams `cbor:"1,keyasint"`
	Nonce   []byte     `cbor:"2,keyasint"`
	Wrapped []byte     `cbor:"3,keyasint"`
}

// KeyFile holds a master key wrapped in one or more slots (S-4.8).
type KeyFile struct {
	Version uint8  `cbor:"1,keyasint"`
	Slots   []slot `cbor:"2,keyasint"`
}

var (
	encMode = func() cbor.EncMode {
		m, err := cbor.CoreDetEncOptions().EncMode()
		if err != nil {
			panic(err)
		}
		return m
	}()
	decMode = func() cbor.DecMode {
		m, err := cbor.DecOptions{
			DupMapKey:        cbor.DupMapKeyEnforcedAPF,
			MaxArrayElements: 64,
			MaxMapPairs:      64,
			MaxNestedLevels:  8,
		}.DecMode()
		if err != nil {
			panic(err)
		}
		return m
	}()
)

func (p slotParams) aad() []byte {
	b, err := encMode.Marshal(p)
	if err != nil {
		panic(err)
	}
	return append([]byte(slotAAD), b...)
}

func wrap(kek []byte, p slotParams, mk MasterKey) slot {
	n := randomNonce()
	nonce := n[:]
	return slot{Params: p, Nonce: nonce, Wrapped: newAEAD(kek).Seal(nil, nonce, mk[:], p.aad())}
}

func unwrap(kek []byte, s slot) (MasterKey, error) {
	var mk MasterKey
	if len(s.Nonce) != NonceSize || len(s.Wrapped) != KeySize+TagSize {
		return mk, ErrFormat
	}
	b, err := newAEAD(kek).Open(nil, s.Nonce, s.Wrapped, s.Params.aad())
	if err != nil {
		return mk, ErrAuth
	}
	copy(mk[:], b)
	clear(b)
	return mk, nil
}

func passKEK(pass []byte, salt []byte, p Argon2Params) []byte {
	return argon2.IDKey(pass, salt, p.Time, p.MemoryKiB, p.Threads, KeySize)
}

// NewKeyFile returns an empty key file; add slots before saving.
func NewKeyFile() *KeyFile { return &KeyFile{Version: keyFileVersion} }

// AddPassphrase adds a slot unlocking mk with passphrase.
func (kf *KeyFile) AddPassphrase(mk MasterKey, passphrase []byte, p Argon2Params) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if len(passphrase) == 0 {
		return errors.New("crypt: empty passphrase")
	}
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	sp := slotParams{Kind: slotPassphrase, Salt: salt, Argon2: p}
	kek := passKEK(passphrase, salt, p)
	defer clear(kek)
	kf.Slots = append(kf.Slots, wrap(kek, sp, mk))
	return nil
}

// recovery key text: base32 of 32 random bytes + 2-byte checksum, in dash-separated groups of 5.
const recoveryChecksum = 2

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// AddRecovery adds a recovery slot and returns the recovery key text.
// Show it to the user once; it is not stored anywhere else.
func (kf *KeyFile) AddRecovery(mk MasterKey) (string, error) {
	rk := make([]byte, KeySize)
	if _, err := rand.Read(rk); err != nil {
		return "", err
	}
	defer clear(rk)
	kek := derive(rk, nil, labelRecovery, KeySize)
	defer clear(kek)
	kf.Slots = append(kf.Slots, wrap(kek, slotParams{Kind: slotRecovery}, mk))
	sum := sha256.Sum256(rk)
	s := b32.EncodeToString(append(rk, sum[:recoveryChecksum]...))
	var groups []string
	for len(s) > 0 {
		n := min(5, len(s))
		groups = append(groups, s[:n])
		s = s[n:]
	}
	return strings.Join(groups, "-"), nil
}

// ErrRecoveryKey means the recovery key text is malformed or mistyped.
var ErrRecoveryKey = errors.New("crypt: invalid recovery key (typo?)")

func parseRecovery(text string) ([]byte, error) {
	s := strings.ToUpper(strings.NewReplacer("-", "", " ", "", "\n", "", "\t", "").Replace(text))
	b, err := b32.DecodeString(s)
	if err != nil || len(b) != KeySize+recoveryChecksum {
		return nil, ErrRecoveryKey
	}
	rk := b[:KeySize]
	sum := sha256.Sum256(rk)
	if sum[0] != b[KeySize] || sum[1] != b[KeySize+1] {
		return nil, ErrRecoveryKey
	}
	return rk, nil
}

// ErrNoSlot means no slot of the requested kind exists.
var ErrNoSlot = errors.New("crypt: no matching key slot")

// Unlock returns the master key using a passphrase. Wrong passphrase gives ErrAuth.
func (kf *KeyFile) Unlock(passphrase []byte) (MasterKey, error) {
	found := false
	for _, s := range kf.Slots {
		if s.Params.Kind != slotPassphrase {
			continue
		}
		found = true
		if err := s.Params.Argon2.Validate(); err != nil || len(s.Params.Salt) != saltSize {
			return MasterKey{}, fmt.Errorf("%w: bad passphrase slot", ErrFormat)
		}
		kek := passKEK(passphrase, s.Params.Salt, s.Params.Argon2)
		mk, err := unwrap(kek, s)
		clear(kek)
		if err == nil {
			return mk, nil
		}
	}
	if !found {
		return MasterKey{}, ErrNoSlot
	}
	return MasterKey{}, ErrAuth
}

// UnlockRecovery returns the master key using the recovery key text.
func (kf *KeyFile) UnlockRecovery(text string) (MasterKey, error) {
	rk, err := parseRecovery(text)
	if err != nil {
		return MasterKey{}, err
	}
	kek := derive(rk, nil, labelRecovery, KeySize)
	defer clear(kek)
	clear(rk)
	found := false
	for _, s := range kf.Slots {
		if s.Params.Kind != slotRecovery {
			continue
		}
		found = true
		if mk, err := unwrap(kek, s); err == nil {
			return mk, nil
		}
	}
	if !found {
		return MasterKey{}, ErrNoSlot
	}
	return MasterKey{}, ErrAuth
}

// Marshal encodes kf as deterministic CBOR.
func (kf *KeyFile) Marshal() ([]byte, error) { return encMode.Marshal(kf) }

// maxKeyFileSize bounds key file input.
const maxKeyFileSize = 64 << 10

// UnmarshalKeyFile decodes and validates a key file.
func UnmarshalKeyFile(b []byte) (*KeyFile, error) {
	if len(b) > maxKeyFileSize {
		return nil, fmt.Errorf("%w: key file too large", ErrFormat)
	}
	var kf KeyFile
	if err := decMode.Unmarshal(b, &kf); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err) //nolint:errorlint // wrap ErrFormat, keep cause as text
	}
	if kf.Version != keyFileVersion {
		return nil, fmt.Errorf("%w: key file version %d", ErrFormat, kf.Version)
	}
	if len(kf.Slots) == 0 {
		return nil, fmt.Errorf("%w: key file has no slots", ErrFormat)
	}
	for _, s := range kf.Slots {
		if s.Params.Kind != slotPassphrase && s.Params.Kind != slotRecovery {
			return nil, fmt.Errorf("%w: slot kind %d", ErrFormat, s.Params.Kind)
		}
	}
	return &kf, nil
}
