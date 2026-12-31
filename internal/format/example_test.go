// SPDX-License-Identifier: MIT

package format_test

import (
	"fmt"

	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/format"
)

// Trees encode to canonical CBOR; decoding rejects any other encoding.
func ExampleMarshal() {
	t := format.NewTree()
	t.Entries = []format.Entry{
		{Name: []byte("b.txt"), Type: format.TypeSymlink, Mode: 0o777, MtimeNs: 1, Target: []byte("a")},
		{Name: []byte("a"), Type: format.TypeDir, Mode: 0o755, MtimeNs: 1, Subtree: crypt.BlockID{1}},
	}
	format.SortEntries(t.Entries)
	b, err := format.Marshal(t)
	if err != nil {
		panic(err)
	}
	typ, ver, _ := format.PeekType(b)
	fmt.Println(typ == format.TypeTree, ver)

	back, err := format.UnmarshalTree(b)
	fmt.Println(err, string(back.Entries[0].Name), string(back.Entries[1].Name))
	// Output:
	// true 1
	// <nil> a b.txt
}
