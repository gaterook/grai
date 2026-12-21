package gpp

import (
	"context"
	"encoding/json"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/localpath"
)

// envMap reads KEY=VALUE entries.
func envMap(entries []string) map[string]string {
	m := map[string]string{}
	for _, e := range entries {
		k, v, _ := strings.Cut(e, "=")
		m[k] = v
	}
	return m
}

// Keep HOME and USERPROFILE out of the environment. Only the worker's
// explicit path checks should see the home supplied by the core.
func TestNativePathEnv(t *testing.T) {
	user, grai := t.TempDir(), t.TempDir()
	roots := localpath.SensitiveRoots(localpath.Env{GOOS: runtime.GOOS, UserHome: user, GraiHome: grai})
	for _, native := range []bool{true, false} {
		env := envMap(workerPathEnv(native, user, roots))
		want := map[string]string{localpath.ProtectedPathsEnv: roots.Encode()}
		if native {
			want[EnvWorkerUserHome] = user
		}
		if len(env) != len(want) {
			t.Errorf("native=%t: got %v, want %v", native, env, want)
		}
		for k, v := range want {
			if env[k] != v {
				t.Errorf("native=%t: %s=%q, want %q", native, k, env[k], v)
			}
		}
	}
	var list []string
	if err := json.Unmarshal([]byte(roots.Encode()), &list); err != nil || !slices.Contains(list, filepath.Join(user, ".ssh")) || !slices.Contains(list, grai) {
		t.Fatalf("the roots %v miss the user's .ssh or GRAI's home: %v", list, err)
	}
	// Without a usable home a worker gets only the core's list, which is
	// empty then: it refuses database files instead of guessing a home.
	unknown := localpath.SensitiveRoots(localpath.Env{GOOS: runtime.GOOS, GraiHome: grai})
	for _, home := range []string{"", "relative/home"} {
		for _, native := range []bool{true, false} {
			env := envMap(workerPathEnv(native, home, unknown))
			if len(env) != 1 || env[localpath.ProtectedPathsEnv] != "[]" {
				t.Errorf("native=%t with home %q: %v", native, home, env)
			}
		}
	}
}

// startHost gives a native worker the variables, computed from the core's
// own home and GRAI's home.
func TestNativeWorkersGetTheUserHome(t *testing.T) {
	user := t.TempDir()
	t.Setenv("HOME", user)
	t.Setenv("USERPROFILE", user)
	m, spec := newFakeManager(t, HostManagerConfig{})
	roots := localpath.SensitiveRoots(localpath.EnvFromOS(m.cfg.GraiHome))
	for _, id := range []string{"go-sql", "go-ssh"} {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		s := spec
		s.ID = id
		h, err := m.GetOrStart(ctx, s)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		env := fakeOK(t, h).Env
		want := map[string]string{EnvWorkerUserHome: user, localpath.ProtectedPathsEnv: roots.Encode()}
		if len(env) != len(want) {
			t.Errorf("%s: got %v, want %v", id, env, want)
		}
		for k, v := range want {
			if env[k] != v {
				t.Errorf("%s: %s=%q, want %q", id, k, env[k], v)
			}
		}
		var paths []string
		if json.Unmarshal([]byte(env[localpath.ProtectedPathsEnv]), &paths) != nil || !slices.Contains(paths, filepath.Join(user, ".ssh")) {
			t.Errorf("%s: the roots miss the user's .ssh: %s", id, env[localpath.ProtectedPathsEnv])
		}
	}
}

func TestWindowsDuckDBJavaArch(t *testing.T) {
	for line, want := range map[string]bool{
		"    os.arch = amd64\r\n":                        true,
		"os.arch=x86_64\n":                               true,
		"os.arch = aarch64\r\n":                          false,
		"os.arch = x86\n":                                false,
		"os.arch = aarch64\n    other.os.arch = amd64\n": false,
		"openjdk version \"25\"\n":                       false,
	} {
		if x64JavaArch.MatchString(line) != want {
			t.Errorf("unexpected JVM architecture for %q", line)
		}
	}
}
