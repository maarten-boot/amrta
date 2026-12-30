// SPDX-License-Identifier: MIT

package format

import (
	"fmt"

	"github.com/maarten-boot/amrta/internal/chunker"
	"github.com/maarten-boot/amrta/internal/compress"
)

// ChunkParams mirrors chunker.Params for storage.
type ChunkParams struct {
	Min uint32 `cbor:"1,keyasint"`
	Avg uint32 `cbor:"2,keyasint"`
	Max uint32 `cbor:"3,keyasint"`
}

// Params converts to chunker.Params.
func (p ChunkParams) Params() chunker.Params {
	return chunker.Params{Min: int(p.Min), Avg: int(p.Avg), Max: int(p.Max)}
}

// Config is the repository configuration (S-2.4, S-3.4). It holds no
// secrets: the server stores it in plain and every client reads it.
// Chunking and compression settings are fixed when the repository is made.
type Config struct {
	T             Type               `cbor:"0,keyasint"`
	V             uint8              `cbor:"1,keyasint"`
	RepoID        []byte             `cbor:"2,keyasint"` // 16 random bytes
	Default       ChunkParams        `cbor:"3,keyasint"`
	Compressed    ChunkParams        `cbor:"4,keyasint"`
	FixedSize     uint32             `cbor:"5,keyasint"`
	Compression   compress.Algorithm `cbor:"6,keyasint"`
	ZstdLevel     uint8              `cbor:"7,keyasint"`
	CreatedUnixNs int64              `cbor:"8,keyasint"`
}

// RepoIDSize is the length of Config.RepoID.
const RepoIDSize = 16

func (*Config) header() (Type, uint8) { return TypeConfig, Version }

// NewConfig returns a Config with the Spec defaults.
func NewConfig(repoID []byte, createdUnixNs int64) *Config {
	conv := func(p chunker.Params) ChunkParams {
		return ChunkParams{Min: uint32(p.Min), Avg: uint32(p.Avg), Max: uint32(p.Max)} //nolint:gosec // validated sizes <= 64 MiB
	}
	return &Config{
		T: TypeConfig, V: Version, RepoID: repoID,
		Default:       conv(chunker.DefaultParams),
		Compressed:    conv(chunker.CompressedParams),
		FixedSize:     uint32(chunker.DefaultFixedSize),
		Compression:   compress.Zstd,
		ZstdLevel:     compress.DefaultLevel,
		CreatedUnixNs: createdUnixNs,
	}
}

// Validate checks c.
func (c *Config) Validate() error {
	if err := checkHeader(c, c.T, c.V); err != nil {
		return err
	}
	if len(c.RepoID) != RepoIDSize {
		return fmt.Errorf("%w: repo ID length %d", ErrFormat, len(c.RepoID))
	}
	for name, p := range map[string]ChunkParams{"default": c.Default, "compressed": c.Compressed} {
		if err := p.Params().Validate(); err != nil {
			return fmt.Errorf("%w: %s chunk params: %v", ErrFormat, name, err) //nolint:errorlint // ErrFormat is the sentinel
		}
	}
	if c.FixedSize < chunker.MinSize || c.FixedSize > chunker.MaxSize {
		return fmt.Errorf("%w: fixed size %d", ErrFormat, c.FixedSize)
	}
	switch c.Compression {
	case compress.None:
		if c.ZstdLevel != 0 {
			return fmt.Errorf("%w: zstd level set without zstd", ErrFormat)
		}
	case compress.Zstd:
		if c.ZstdLevel < 1 || c.ZstdLevel > 22 {
			return fmt.Errorf("%w: zstd level %d", ErrFormat, c.ZstdLevel)
		}
	default:
		return fmt.Errorf("%w: compression %v", ErrFormat, c.Compression)
	}
	return nil
}

// UnmarshalConfig decodes and validates a Config.
func UnmarshalConfig(b []byte) (*Config, error) {
	var c Config
	if err := unmarshal(b, &c); err != nil {
		return nil, err
	}
	return &c, nil
}
