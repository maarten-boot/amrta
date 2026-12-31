// SPDX-License-Identifier: MIT

// Command amrta is the amrta backup client.
package main

import (
	"os"

	"github.com/maarten-boot/amrta/internal/clientcmd"
)

func main() {
	os.Exit(clientcmd.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
