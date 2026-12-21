// Command fakegrai answers `version --json` the way grai does, for the tests
// of package-cli. FAKEGRAI_MODE makes it fail in the ways the tests need.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/gaterook/grai/internal/version"
)

func main() {
	if len(os.Args) != 3 || os.Args[1] != "version" || os.Args[2] != "--json" {
		os.Exit(2)
	}
	// package-cli runs it with its own GRAI home and automatic updates off.
	if os.Getenv("GRAI_NO_AUTO_UPDATE") != "1" || os.Getenv("GRAI_HOME") == "" || os.Getenv("GRAI_HOME") == os.Getenv("FAKEGRAI_OUTER_HOME") {
		os.Exit(3)
	}
	info := version.Current()
	switch os.Getenv("FAKEGRAI_MODE") {
	case "fail":
		fmt.Fprintln(os.Stderr, "broken")
		os.Exit(1)
	case "garbage":
		fmt.Println("grai v1")
		return
	case "sleep":
		time.Sleep(time.Minute)
	case "other-version":
		info.Version += "-other"
	case "test-key":
		info.ExtraUpdateKeys = true
	case "json-then-fail":
		_ = json.NewEncoder(os.Stdout).Encode(info)
		os.Exit(1)
	}
	_ = json.NewEncoder(os.Stdout).Encode(info)
}
