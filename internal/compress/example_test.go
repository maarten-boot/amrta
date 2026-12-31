// SPDX-License-Identifier: MIT

package compress_test

import (
	"bytes"
	"fmt"

	"github.com/maarten-boot/amrta/internal/compress"
)

// Compress keeps the zstd output only if it is smaller; Decompress needs the
// original size.
func ExampleCompressor() {
	c, err := compress.NewCompressor(compress.DefaultLevel)
	if err != nil {
		panic(err)
	}
	src := bytes.Repeat([]byte("amrta "), 1000)
	out, alg := c.Compress(nil, src)
	fmt.Println(alg, len(out) < len(src))

	back, err := compress.Decompress(nil, out, alg, len(src))
	fmt.Println(err, bytes.Equal(back, src))

	_, alg = c.Compress(nil, []byte("x"))
	fmt.Println(alg)
	// Output:
	// zstd true
	// <nil> true
	// none
}
