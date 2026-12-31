// SPDX-License-Identifier: MIT

package hash_test

import (
	"fmt"

	"github.com/maarten-boot/amrta/internal/hash"
)

// A content key is [SHA-256, BLAKE3, len]; its text form round-trips.
func ExampleSum() {
	k := hash.Sum([]byte("abc"))
	fmt.Println(k.Len)
	p, err := hash.ParseKey(k.String())
	fmt.Println(err, p == k)
	// Output:
	// 3
	// <nil> true
}

// Hasher streams data and yields the same key as Sum.
func ExampleHasher() {
	h := hash.New()
	_, _ = h.Write([]byte("ab"))
	_, _ = h.Write([]byte("c"))
	fmt.Println(h.Key() == hash.Sum([]byte("abc")))
	// Output: true
}
