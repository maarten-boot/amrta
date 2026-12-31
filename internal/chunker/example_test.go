// SPDX-License-Identifier: MIT

package chunker_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"

	"github.com/maarten-boot/amrta/internal/chunker"
)

// Split a stream with FastCDC; every chunk is within [Min, Max] except the last.
func ExampleNew() {
	data := make([]byte, 1<<20)
	_, _ = rand.NewChaCha8([32]byte{1}).Read(data) // deterministic example input
	s, err := chunker.New(bytes.NewReader(data), chunker.DefaultParams)
	if err != nil {
		panic(err)
	}
	var total uint64
	inBounds := true
	for {
		c, err := s.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			panic(err)
		}
		n := len(c.Data)
		if c.Offset+uint64(n) < uint64(len(data)) && (n < chunker.DefaultParams.Min || n > chunker.DefaultParams.Max) {
			inBounds = false
		}
		total += uint64(n)
	}
	fmt.Println(total, inBounds)
	// Output: 1048576 true
}

// Fixed-size chunking, selected per path rule.
func ExampleNewFixed() {
	s, _ := chunker.NewFixed(bytes.NewReader(make([]byte, 10000)), 4096)
	for {
		c, err := s.Next()
		if err != nil {
			break
		}
		fmt.Println(c.Offset, len(c.Data))
	}
	// Output:
	// 0 4096
	// 4096 4096
	// 8192 1808
}
