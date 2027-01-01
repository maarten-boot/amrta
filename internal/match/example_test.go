// SPDX-License-Identifier: MIT

package match_test

import (
	"fmt"
	"strings"

	"github.com/maarten-boot/amrta/internal/match"
)

// Command-line patterns are relative to "/": "*.o" matches at any depth,
// "/home/*/.cache/" is anchored and matches dirs only.
func ExampleParseAll() {
	set, err := match.ParseAll([]string{"*.o", "/home/*/.cache/"}, "/")
	if err != nil {
		panic(err)
	}
	fmt.Println(set.Match("/src/lib/x.o", false))
	fmt.Println(set.Match("/home/ann/.cache", true))
	fmt.Println(set.Match("/home/ann/.cache", false))
	fmt.Println(set.Match("/home/ann/work/.cache", true))
	// Output:
	// true
	// true
	// false
	// false
}

// A .amrtaignore file applies below its own dir; a leading '/' anchors to it.
func ExampleReadFrom() {
	set, err := match.ReadFrom(strings.NewReader("# build output\n/dist/\n*.tmp\n"), "/home/ann/proj", ".amrtaignore")
	if err != nil {
		panic(err)
	}
	fmt.Println(set.Match("/home/ann/proj/dist", true))
	fmt.Println(set.Match("/home/ann/proj/sub/dist", true))
	fmt.Println(set.Match("/home/ann/proj/sub/a.tmp", false))
	fmt.Println(set.Match("/home/ann/other/a.tmp", false))
	// Output:
	// true
	// false
	// true
	// false
}
