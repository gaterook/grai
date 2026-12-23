// Command test runs the tests of the most important functions, which
// scripts/essential-tests.json names. Every other test is off until the code
// that it covers changes. Then the person or the agent who changed the code
// runs it. "go run ./scripts/test connectors" runs the tests of all connectors,
// for a release or after a change of code that they share, and
// "go run ./scripts/test all" runs everything.
package main

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// core names the packages of the main module that the usual run vets. It
// leaves out the connector workers, and ./... would also find Go files under
// ai/, build/ and dist/.
var core = []string{"./cmd/...", "./internal/...", "./scripts/...", "./ui/..."}

// part is a group of commands that run one after another, beside the others.
type part struct {
	name  string
	steps []step
}

type step struct {
	dir  string
	args []string
	// want maps a package or a test file to the tests that must pass.
	want map[string][]string
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if _, err := os.Stat("cmd/grai/main.go"); err != nil {
		return fmt.Errorf("run this from the root of the repository: go run ./scripts/test")
	}
	b, err := os.ReadFile("scripts/essential-tests.json")
	if err != nil {
		return err
	}
	var list map[string][]string
	if err := json.Unmarshal(b, &list); err != nil {
		return fmt.Errorf("scripts/essential-tests.json: %w", err)
	}
	var parts []part
	switch strings.Join(args, " ") {
	case "":
		parts = essential(list)
	case "connectors":
		parts, err = connectors()
	case "all":
		parts, err = everything()
	default:
		err = fmt.Errorf("usage: go run ./scripts/test [connectors|all]")
	}
	if err != nil {
		return err
	}
	env, err := environment()
	if err != nil {
		return err
	}
	return runParts(parts, env, out)
}

// environment keeps the tests away from the person's GRAI home and keystore.
func environment() ([]string, error) {
	home, err := filepath.Abs(filepath.Join(".cache", "test-home"))
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		return nil, err
	}
	env := append(os.Environ(), "GRAI_HOME="+home, "GRAI_KEYSTORE=file", "GRAI_NO_AUTO_UPDATE=1", "GOWORK=off")
	if os.Getenv("CGO_ENABLED") == "" {
		env = append(env, "CGO_ENABLED=0")
	}
	return env, nil
}

// essential returns the usual run: one go test command for all listed
// packages and one node command for all listed interface tests.
func essential(list map[string][]string) []part {
	goTests, uiTests := map[string][]string{}, map[string][]string{}
	for path, names := range list {
		if strings.HasSuffix(path, ".mjs") {
			uiTests[path] = names
		} else {
			goTests[path] = names
		}
	}
	test := []string{"go", "test", "-json", "-run", pattern(goTests)}
	for _, dir := range slices.Sorted(maps.Keys(goTests)) {
		test = append(test, "./"+dir)
	}
	node := append([]string{"node", "--test", "--test-reporter=spec", "--test-name-pattern=" + pattern(uiTests)}, slices.Sorted(maps.Keys(uiTests))...)
	return []part{
		{"core", []step{{args: append([]string{"go", "vet"}, core...)}, {args: test, want: goTests}}},
		{"interface", []step{{args: node, want: uiTests}}},
	}
}

// connectors returns the tests of the workers in the main module and, beside
// them, of those with a module of their own.
func connectors() ([]part, error) {
	shared := part{"connectors", []step{{args: []string{"go", "vet", "./workers/..."}}, {args: []string{"go", "test", "./workers/..."}}}}
	workers := part{name: "connector modules"}
	mods, err := filepath.Glob("workers/*/go.mod")
	if err != nil || len(mods) == 0 {
		return nil, fmt.Errorf("no connector modules found: %v", err)
	}
	for _, mod := range mods {
		tags := []string{""}
		if filepath.ToSlash(mod) == "workers/sql/go.mod" {
			tags = append(tags, "sqlserver", "oracle")
		}
		for _, tag := range tags {
			for _, command := range []string{"vet", "test"} {
				workers.steps = append(workers.steps, step{dir: filepath.Dir(mod), args: []string{"go", command, "-tags=" + tag, "./..."}})
			}
		}
	}
	return []part{shared, workers}, nil
}

func everything() ([]part, error) {
	parts, err := connectors()
	if err != nil {
		return nil, err
	}
	ui, err := filepath.Glob("ui/test/*.mjs")
	if err != nil || len(ui) == 0 {
		return nil, fmt.Errorf("no interface tests found: %v", err)
	}
	return append(parts,
		part{"core", []step{{args: append([]string{"go", "vet"}, core...)}, {args: append([]string{"go", "test"}, core...)}}},
		part{"interface", []step{{args: append([]string{"node", "--test"}, ui...)}}},
		part{"release scripts", []step{{args: []string{"python3", "-B", "-m", "unittest", "discover", "-b", "-s", "scripts/release"}}}},
	), nil
}

// pattern matches exactly the listed names.
func pattern(tests map[string][]string) string {
	var names []string
	for _, listed := range tests {
		for _, name := range listed {
			names = append(names, regexp.QuoteMeta(name))
		}
	}
	slices.Sort(names)
	return "^(" + strings.Join(slices.Compact(names), "|") + ")$"
}

func runParts(parts []part, env []string, out io.Writer) error {
	start := time.Now()
	var mu sync.Mutex
	var wg sync.WaitGroup
	var failed []string
	for _, p := range parts {
		wg.Go(func() {
			began := time.Now()
			log, count, err := p.run(env)
			mu.Lock()
			defer mu.Unlock()
			took := time.Since(began).Round(time.Second)
			if err != nil {
				failed = append(failed, p.name)
				fmt.Fprintf(out, "%s\nFAILED %s after %s: %v\n", log, p.name, took, err)
				return
			}
			fmt.Fprintf(out, "passed %s", p.name)
			if count > 0 {
				fmt.Fprintf(out, ", %d tests", count)
			}
			fmt.Fprintf(out, ", %s\n", took)
		})
	}
	wg.Wait()
	if len(failed) > 0 {
		slices.Sort(failed)
		return fmt.Errorf("failed: %s", strings.Join(failed, ", "))
	}
	fmt.Fprintf(out, "All parts passed in %s\n", time.Since(start).Round(time.Second))
	return nil
}

func (p part) run(env []string) (log string, count int, err error) {
	for _, s := range p.steps {
		cmd := exec.Command(s.args[0], s.args[1:]...)
		cmd.Dir, cmd.Env = s.dir, env
		b, err := cmd.CombinedOutput()
		log, passed := readable(b)
		if err != nil {
			return log, count, fmt.Errorf("%s %s in %s: %w", s.args[0], s.args[1], cmp.Or(s.dir, "."), err)
		}
		// A renamed, removed or skipped test must not leave the list unnoticed.
		if names := missing(s.want, passed); len(names) > 0 {
			return log, count, fmt.Errorf("scripts/essential-tests.json names tests that did not pass here:\n  %s", strings.Join(names, "\n  "))
		}
		for _, names := range s.want {
			count += len(names)
		}
	}
	return "", count, nil
}

// passes holds the tests that a command reported as passed. Go names their
// package and node does not name their file.
type passes map[string]bool

func missing(want map[string][]string, passed passes) []string {
	var out []string
	for path, names := range want {
		for _, name := range names {
			if !passed[path+" "+name] && !passed["node "+name] {
				out = append(out, path+": "+name)
			}
		}
	}
	slices.Sort(out)
	return out
}

var nodePass = regexp.MustCompile(`^✔ (.*) \([0-9.]+ms\)$`)

const module = "github.com/gaterook/grai/"

// readable turns the JSON events of go test into the text of the tests that
// failed and collects the names of those that passed. Other output stays.
func readable(b []byte) (string, passes) {
	type event struct{ Action, Package, Test, Output string }
	var log strings.Builder
	passed, held := passes{}, map[string]*strings.Builder{}
	scan := bufio.NewScanner(bytes.NewReader(b))
	scan.Buffer(nil, 64<<20)
	for scan.Scan() {
		line := scan.Text()
		var e event
		if !strings.HasPrefix(line, "{") || json.Unmarshal([]byte(line), &e) != nil || e.Action == "" {
			if m := nodePass.FindStringSubmatch(line); m != nil {
				passed["node "+m[1]] = true
			}
			log.WriteString(line + "\n")
			continue
		}
		key := e.Package + " " + e.Test
		switch e.Action {
		case "build-output":
			log.WriteString(e.Output)
		case "output":
			if held[key] == nil {
				held[key] = &strings.Builder{}
			}
			held[key].WriteString(e.Output)
		case "pass":
			passed[strings.TrimPrefix(key, module)] = true
			delete(held, key)
		case "fail", "skip":
			if held[key] != nil {
				log.WriteString(held[key].String())
				delete(held, key)
			}
		}
	}
	// A package that stops in the middle of a test reports no result for it.
	for _, key := range slices.Sorted(maps.Keys(held)) {
		log.WriteString(held[key].String())
	}
	return log.String(), passed
}
