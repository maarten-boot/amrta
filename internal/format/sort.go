// SPDX-License-Identifier: MIT

package format

import (
	"bytes"
	"slices"

	"github.com/maarten-boot/amrta/internal/crypt"
)

// SortIDs sorts block IDs by their bytes, the order RefLists and RefParts use.
func SortIDs(ids []crypt.BlockID) {
	slices.SortFunc(ids, func(a, b crypt.BlockID) int { return bytes.Compare(a[:], b[:]) })
}

// SortEntries sorts tree entries by name, as Validate requires.
func SortEntries(es []Entry) {
	slices.SortFunc(es, func(a, b Entry) int { return bytes.Compare(a.Name, b.Name) })
}

// SortXattrs sorts xattrs by name, as Validate requires.
func SortXattrs(xs []Xattr) {
	slices.SortFunc(xs, func(a, b Xattr) int { return bytes.Compare(a.Name, b.Name) })
}
