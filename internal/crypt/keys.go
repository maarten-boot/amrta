// SPDX-License-Identifier: MIT

// Package crypt implements amrta's key hierarchy, key file and chunk
// envelopes (Spec S-4, ADR-0004).
package crypt

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// KeySize is the size of every symmetric key.
const KeySize = 32

// MasterKey is a client's root secret. It never leaves the client (S-4.10).
type MasterKey [KeySize]byte

// HKDF info labels. Part of the format: never change.
const (
	labelData      = "amrta/v1/data"
	labelID        = "amrta/v1/id"
	labelMeta      = "amrta/v1/meta"
	labelEd25519   = "amrta/v1/ed25519"
	labelRecovery  = "amrta/v1/recovery"
	labelConvKey   = "amrta/v1/convergent-key"
	labelConvNonce = "amrta/v1/convergent-nonce"
)

// Errors.
var (
	// ErrAuth means decryption failed: wrong key or tampered data.
	ErrAuth = errors.New("crypt: authentication failed")
	// ErrFormat means the input is not a valid envelope or key file.
	ErrFormat = errors.New("crypt: invalid format")
	// ErrID means a block's content does not match its ID.
	ErrID = errors.New("crypt: block ID mismatch")
)

// NewMasterKey returns a fresh random master key.
func NewMasterKey() (MasterKey, error) {
	var mk MasterKey
	if _, err := rand.Read(mk[:]); err != nil {
		return mk, fmt.Errorf("crypt: random: %w", err)
	}
	return mk, nil
}

// Wipe overwrites mk (best effort, S-20.7).
func (mk *MasterKey) Wipe() { clear(mk[:]) }

func derive(secret []byte, salt []byte, info string, n int) []byte {
	out, err := hkdf.Key(sha256.New, secret, salt, info, n)
	if err != nil { // only for n > 255*32
		panic(err)
	}
	return out
}

// Keys are the subkeys derived from a MasterKey.
type Keys struct {
	data, id, meta []byte
	identity       ed25519.PrivateKey
}

// Derive computes all subkeys from mk.
func Derive(mk MasterKey) *Keys {
	return &Keys{
		data:     derive(mk[:], nil, labelData, KeySize),
		id:       derive(mk[:], nil, labelID, KeySize),
		meta:     derive(mk[:], nil, labelMeta, KeySize),
		identity: ed25519.NewKeyFromSeed(derive(mk[:], nil, labelEd25519, ed25519.SeedSize)),
	}
}

// Identity returns the client's Ed25519 key pair (S-7.3, ADR-0004 A-2).
func (k *Keys) Identity() ed25519.PrivateKey { return k.identity }

// PublicKey returns the client's Ed25519 public key.
func (k *Keys) PublicKey() ed25519.PublicKey {
	return k.identity.Public().(ed25519.PublicKey) //nolint:errcheck,forcetypeassert // always ed25519.PublicKey
}

// Wipe overwrites all subkeys (best effort).
func (k *Keys) Wipe() {
	clear(k.data)
	clear(k.id)
	clear(k.meta)
	clear(k.identity)
}

func (k *Keys) mac(parts ...[]byte) BlockID {
	m := hmac.New(sha256.New, k.id)
	for _, p := range parts {
		m.Write(p)
	}
	var id BlockID
	m.Sum(id[:0])
	return id
}

func newAEAD(key []byte) cipherAEAD {
	a, err := chacha20poly1305.NewX(key)
	if err != nil { // only for wrong key length
		panic(err)
	}
	return a
}
