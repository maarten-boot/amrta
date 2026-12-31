// SPDX-License-Identifier: MIT

package classify_test

import (
	"bytes"
	"fmt"
	"math/rand/v2"

	"github.com/maarten-boot/amrta/internal/classify"
)

// Classify decides the chunking class from the first SampleSize bytes.
func ExampleClassify() {
	text := bytes.Repeat([]byte("the quick brown fox jumps over the lazy dog\n"), 2000)
	noise := make([]byte, classify.SampleSize)
	_, _ = rand.NewChaCha8([32]byte{1}).Read(noise) // deterministic example input
	png := append([]byte("\x89PNG\r\n\x1a\n"), text...)

	fmt.Println(classify.Classify(text[:classify.SampleSize]))
	fmt.Println(classify.Classify(noise))
	fmt.Println(classify.Classify(png[:classify.SampleSize]))
	// Output:
	// default
	// compressed
	// compressed
}
