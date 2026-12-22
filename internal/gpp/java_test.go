package gpp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

var javaOptionVars = []string{"JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "JAVA_OPTS", "CLASSPATH"}

// A copy of this test binary named java[.exe] handles probes and host launches.
func serveFakeJava() {
	exe := os.Args[0]
	if err := os.WriteFile(exe+".called", nil, 0o600); err != nil {
		panic(err)
	}
	for _, key := range javaOptionVars {
		if _, ok := os.LookupEnv(key); ok {
			panic("inherited " + key)
		}
	}
	if os.Getenv("JAVA_HOME") != "" || strings.Contains(os.Getenv("PATH"), "ambient-java") {
		panic("inherited ambient Java installation")
	}
	if os.Args[len(os.Args)-1] == "-version" {
		report, err := os.ReadFile(exe + ".version")
		if err != nil {
			panic(err)
		}
		fmt.Fprintln(os.Stderr, string(report))
		return
	}
	serveFakeWorker()
}

func fakeJava(t *testing.T, home, report string) string {
	t.Helper()
	path := filepath.Join(home, "bin", "java")
	if runtime.GOOS == "windows" {
		path += ".exe"
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := copyExecutable(fakeWorkerBinary(t), path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".version", []byte(report), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestJavaProbeTimeout(t *testing.T) {
	for _, tc := range []struct {
		os      string
		private bool
		seconds int
	}{
		{"windows", true, 30},
		{"windows", false, 5},
		{"linux", true, 5},
		{"darwin", true, 5},
	} {
		if got := javaProbeTimeout(tc.os, tc.private); got != time.Duration(tc.seconds)*time.Second {
			t.Errorf("%s private=%t: got %s, want %ds", tc.os, tc.private, got, tc.seconds)
		}
	}
}

func TestJavaProbeDeadline(t *testing.T) {
	exe := fakeJava(t, t.TempDir(), `openjdk version "25"`)
	if _, _, err := locateJavaCandidates([]javaCandidate{{path: exe, timeout: 0}}, false); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expired Java probe deadline: %v", err)
	}
}

func TestLocatePrivateJava(t *testing.T) {
	const valid = "openjdk version \"25.0.1\"\nos.arch = amd64"
	host := filepath.Join(t.TempDir(), "ambient-java")
	ambient := fakeJava(t, host, valid)
	t.Setenv("JAVA_HOME", host)
	t.Setenv("PATH", filepath.Dir(ambient))
	for _, k := range javaOptionVars {
		t.Setenv(k, "-invalid")
	}
	dir := t.TempDir()
	for _, missing := range []string{"", dir} {
		if exe, _, err := LocatePrivateJava(missing, false); err == nil {
			t.Fatalf("found %q in missing private JRE %q", exe, missing)
		}
	}
	escaped := t.TempDir()
	if err := os.Symlink(filepath.Dir(ambient), filepath.Join(escaped, "bin")); err == nil {
		if exe, _, err := LocatePrivateJava(escaped, false); err == nil {
			t.Fatalf("followed link to %q", exe)
		}
	}
	fakeJava(t, dir, "openjdk version \"21\"\nos.arch = amd64")
	if _, _, err := LocatePrivateJava(dir, false); err == nil {
		t.Fatal("accepted Java 21")
	}
	mac := fakeJava(t, filepath.Join(dir, "Contents", "Home"), valid)
	if got, major, err := LocatePrivateJava(dir, true); err != nil || got != mac || major != 25 {
		t.Fatalf("nested JRE = %q, %d, %v", got, major, err)
	}
	arm := t.TempDir()
	armExe := fakeJava(t, arm, "openjdk version \"25\"\nos.arch = aarch64")
	if _, _, err := LocatePrivateJava(arm, true); err == nil {
		t.Fatal("accepted Arm JVM despite x64 requirement")
	}
	if got, major, err := LocatePrivateJava(arm, false); err != nil || got != armExe || major != 25 {
		t.Fatalf("standard JRE = %q, %d, %v", got, major, err)
	}
	if _, err := os.Stat(ambient + ".called"); !os.IsNotExist(err) {
		t.Fatalf("probed ambient JVM: %v", err)
	}
}

func TestJavaResolver(t *testing.T) {
	for _, key := range javaOptionVars {
		t.Setenv(key, "-invalid")
	}
	first := fakeJava(t, t.TempDir(), "openjdk version \"25\"")
	next := fakeJava(t, t.TempDir(), "openjdk version \"26\"")
	missing := errors.New("no Java available")
	var calls int
	ctx := t.Context()
	m, spec := newFakeManager(t, HostManagerConfig{
		PluginHostJar: fakeWorkerBinary(t), JavaPath: first,
		JavaResolver: func(got context.Context, module string) (string, int, error) {
			if got != ctx || module != "h2" {
				t.Fatalf("unexpected resolver call for %q", module)
			}
			calls++
			switch calls {
			case 1:
				return "", 0, missing
			case 2:
				return first, 25, nil
			default:
				return next, 26, nil
			}
		},
	})
	check := func(path string, major, count int) {
		t.Helper()
		if exe, version := m.LastJava(); exe != path || version != major || calls != count {
			t.Fatalf("LastJava = (%q, %d), resolver calls = %d", exe, version, calls)
		}
	}
	if _, err := m.GetOrStart(ctx, spec); err != nil {
		t.Fatal(err)
	}
	check("", 0, 0) // native hosts do not resolve Java
	spec.Native, spec.ID, spec.DataDir = false, "h2", ""
	if _, err := m.GetOrStart(ctx, spec); !errors.Is(err, missing) {
		t.Fatalf("ignored resolution failure: %v", err)
	}
	check("", 0, 1)
	for range 2 {
		if h, err := m.GetOrStart(ctx, spec); err != nil || h.cmd.Path != first {
			t.Fatalf("initial host: %v", err)
		}
		check(first, 25, 2) // reuse does not trigger another probe
	}
	spec.Version = "2"
	spec.ExpectedHashes = map[string]string{"missing": "hash"}
	if _, err := m.GetOrStart(ctx, spec); err == nil {
		t.Fatal("expected module verification failure")
	}
	check(first, 25, 3)
	spec.ExpectedHashes = nil
	if h, err := m.GetOrStart(ctx, spec); err != nil || h.cmd.Path != next {
		t.Fatalf("replacement host: %v", err)
	}
	check(next, 26, 4)
}
