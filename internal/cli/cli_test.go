// SPDX-License-Identifier: MIT

package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/maarten-boot/amrta/internal/exitcode"
)

func TestRun(t *testing.T) {
	tests := []struct {
		name   string
		args   []string
		code   int
		stdout string
		stderr string
	}{
		{"version", []string{"--version"}, exitcode.OK, "amrta dev", ""},
		{"help", []string{"-h"}, exitcode.OK, "", "Usage"},
		{"no args", nil, exitcode.Usage, "", "Usage"},
		{"unknown command", []string{"frobnicate"}, exitcode.Usage, "", "unknown command"},
		{"bad flag", []string{"--nope"}, exitcode.Usage, "", "flag provided but not defined"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errb bytes.Buffer
			if got := Run("amrta", tt.args, &out, &errb); got != tt.code {
				t.Errorf("code = %d, want %d", got, tt.code)
			}
			if !strings.Contains(out.String(), tt.stdout) {
				t.Errorf("stdout = %q, want %q", out.String(), tt.stdout)
			}
			if !strings.Contains(errb.String(), tt.stderr) {
				t.Errorf("stderr = %q, want %q", errb.String(), tt.stderr)
			}
		})
	}
}
