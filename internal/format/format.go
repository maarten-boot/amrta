// SPDX-License-Identifier: MIT

// Package format defines amrta's stored objects and their encoding
// (Spec S-10.3, S-10.4): deterministic CBOR (RFC 8949 core deterministic
// encoding), integer map keys, a type and version in every object.
//
// File names, paths and symlink targets are raw bytes, not strings:
// Linux names need not be valid UTF-8.
//
// Decoding accepts only the canonical encoding. Consequence: a reader
// rejects objects with fields it doesn't know, so adding any field
// requires a new object version.
package format

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

// Type identifies an object kind. Stored on disk: never renumber.
type Type uint8

// Object types.
const (
	TypeConfig   Type = 1
	TypeTree     Type = 2
	TypeSnapshot Type = 3
	TypeRefList  Type = 4
	TypeRefPart  Type = 5
)

func (t Type) String() string {
	switch t {
	case TypeConfig:
		return "config"
	case TypeTree:
		return "tree"
	case TypeSnapshot:
		return "snapshot"
	case TypeRefList:
		return "reflist"
	case TypeRefPart:
		return "refpart"
	}
	return fmt.Sprintf("unknown(%d)", uint8(t))
}

// Version is the object format version written by this code.
const Version = 1

// MaxObjectSize bounds decoder input (a tree with ~1 M entries fits).
const MaxObjectSize = 512 << 20

// ErrFormat reports an invalid or unsupported object.
var ErrFormat = errors.New("format: invalid object")

var (
	encMode = must(cbor.CoreDetEncOptions().EncMode())
	decMode = must(cbor.DecOptions{
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		MaxNestedLevels:  16,
		MaxArrayElements: 1 << 26,
		MaxMapPairs:      1 << 10,
		IndefLength:      cbor.IndefLengthForbidden, // not produced by deterministic encoding
		UTF8:             cbor.UTF8RejectInvalid,
	}.DecMode())
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// object is implemented by every stored type.
type object interface {
	header() (Type, uint8)
	Validate() error
}

// Marshal validates o and encodes it deterministically.
func Marshal(o object) ([]byte, error) {
	if err := o.Validate(); err != nil {
		return nil, err
	}
	return encMode.Marshal(o)
}

// probe reads only the type and version of an encoded object.
type probe struct {
	T Type  `cbor:"0,keyasint"`
	V uint8 `cbor:"1,keyasint"`
}

// PeekType returns the type and version of an encoded object.
func PeekType(b []byte) (Type, uint8, error) {
	var p probe
	if len(b) > MaxObjectSize {
		return 0, 0, fmt.Errorf("%w: %d bytes exceeds limit", ErrFormat, len(b))
	}
	if err := decMode.Unmarshal(b, &p); err != nil {
		return 0, 0, fmt.Errorf("%w: %v", ErrFormat, err) //nolint:errorlint // ErrFormat is the sentinel
	}
	return p.T, p.V, nil
}

func unmarshal(b []byte, o object) error {
	t, v, err := PeekType(b)
	if err != nil {
		return err
	}
	wantT, wantV := o.header()
	if t != wantT {
		return fmt.Errorf("%w: object is %v, want %v", ErrFormat, t, wantT)
	}
	if v != wantV {
		return fmt.Errorf("%w: %v version %d unsupported", ErrFormat, t, v)
	}
	if err := decMode.Unmarshal(b, o); err != nil {
		return fmt.Errorf("%w: %v", ErrFormat, err) //nolint:errorlint // ErrFormat is the sentinel
	}
	if err := o.Validate(); err != nil {
		return err
	}
	// Canonical form only: one object has exactly one encoding. Rejects
	// unknown fields, explicit zero values and any other non-deterministic
	// encoding, so stored bytes (and their IDs) can't be malleated.
	canon, err := encMode.Marshal(o)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrFormat, err) //nolint:errorlint // ErrFormat is the sentinel
	}
	if !bytes.Equal(canon, b) {
		return fmt.Errorf("%w: %v not in canonical encoding", ErrFormat, wantT)
	}
	return nil
}

func checkHeader(o object, t Type, v uint8) error {
	wantT, wantV := o.header()
	if t != wantT || v != wantV {
		return fmt.Errorf("%w: header %v/v%d, want %v/v%d", ErrFormat, t, v, wantT, wantV)
	}
	return nil
}
