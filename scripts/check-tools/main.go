// Command check-tools checks successful executions from a single verbose
// integration run against the separately pinned connector contracts.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
)

func main() {
	if err := run(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(log io.Reader, out io.Writer) error {
	b, err := os.ReadFile("cmd/grai-pack/testdata/contract.json")
	if err != nil {
		return err
	}
	var contract map[string]string
	if err := json.Unmarshal(b, &contract); err != nil {
		return err
	}
	pairs, err := check(log, contract)
	if err != nil {
		return err
	}
	counts := map[string]int{}
	for _, key := range pairs {
		kind, _, _ := strings.Cut(key, "/")
		counts[kind]++
	}
	if len(counts) != 52 || len(pairs) != 469 || counts["duckdb"] != 4 || counts["h2"] != 4 || counts["msaccess"] != 4 {
		return fmt.Errorf("unexpected tool totals: %d types with %d tools", len(counts), len(pairs))
	}
	for _, kind := range slices.Sorted(maps.Keys(counts)) {
		fmt.Fprintf(out, "%-20s %3d\n", kind, counts[kind])
	}
	fmt.Fprintf(out, "Verified %d tools across %d connector types (457 Go, 12 JDBC)\n", len(pairs), len(counts))
	return nil
}

func check(log io.Reader, contract map[string]string) ([]string, error) {
	missing := map[string]bool{}
	for key := range contract {
		if strings.Contains(key, "/") {
			missing[key] = true
		}
	}
	seen := map[string]bool{}
	scan := bufio.NewScanner(log)
	scan.Buffer(nil, 4<<20)
	for scan.Scan() {
		line := scan.Text()
		if !strings.HasPrefix(line, "GRAI_EXEC_OK ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			return nil, fmt.Errorf("malformed tool verification line")
		}
		key := fields[1] + "/" + fields[2]
		if !missing[key] && !seen[key] {
			return nil, fmt.Errorf("unrecognized execution %s", key)
		}
		seen[key] = true
		delete(missing, key)
	}
	if err := scan.Err(); err != nil {
		return nil, err
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("no successful execution for %d tools: %s", len(missing), strings.Join(slices.Sorted(maps.Keys(missing)), ", "))
	}
	return slices.Sorted(maps.Keys(seen)), nil
}
