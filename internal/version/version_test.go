// SPDX-License-Identifier: MIT

package version

import (
	"strings"
	"testing"
)

func TestString(t *testing.T) {
	s := String("amrta")
	for _, want := range []string{"amrta", Version, Commit, "linux"} {
		if !strings.Contains(s, want) {
			t.Errorf("String() = %q, missing %q", s, want)
		}
	}
}
