// Command brokengrai is a release of GRAI that this computer can run, but whose
// daemon does not start. The end-to-end test of automatic updates installs it.
package main

import (
	"fmt"
	"os"
)

var version string // set with -ldflags

func main() {
	if len(os.Args) == 3 && os.Args[1] == "update" && os.Args[2] == "--trial" {
		fmt.Printf("{\"version\": %q, \"protocolVersion\": 1, \"commit\": \"release\"}\n", version)
		return
	}
	fmt.Fprintln(os.Stderr, "Error: this release is broken")
	os.Exit(1)
}
