// SPDX-License-Identifier: MIT

// Command amrta is the amrta backup client.
package main

import (
	"os"

	"github.com/maarten-boot/amrta/internal/cli"
)

func main() {
	os.Exit(cli.Run("amrta", os.Args[1:], os.Stdout, os.Stderr))
}
