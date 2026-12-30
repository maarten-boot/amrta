// SPDX-License-Identifier: MIT

// Command amrta-server is the amrta backup server.
package main

import (
	"os"

	"github.com/maarten-boot/amrta/internal/cli"
)

func main() {
	os.Exit(cli.Run("amrta-server", os.Args[1:], os.Stdout, os.Stderr))
}
