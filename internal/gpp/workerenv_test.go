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

// homeKey is the variable through which go-duckdb's driver finds the home.
func homeKey() string {
	if runtime.GOOS == "windows" {
		return "USERPROFILE"
	}
	return "HOME"
}

// Every native worker learns the user's home and the sensitive roots, so
// that "~" in a local path works and its checks hold in every worker. Only
// go-duckdb, whose driver needs it, also gets HOME.
func TestNativePathEnv(t *testing.T) {
	user, grai := t.TempDir(), t.TempDir()
	roots := localpath.SensitiveRoots(localpath.Env{GOOS: runtime.GOOS, UserHome: user, GraiHome: grai})
	for _, id := range []string{"go-sql", "go-kubernetes", "go-ssh", "go-http", "go-fake", "go-duckdb"} {
		env := envMap(nativePathEnv(id, user, roots))
		want := map[string]string{EnvWorkerUserHome: user, localpath.ProtectedPathsEnv: roots.Encode()}
		if id == "go-duckdb" {
			want[homeKey()] = user
		}
		if len(env) != len(want) {
			t.Errorf("%s: got %v, want %v", id, env, want)
		}
		for k, v := range want {
			if env[k] != v {
				t.Errorf("%s: %s=%q, want %q", id, k, env[k], v)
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
		for _, id := range []string{"go-sql", "go-duckdb"} {
			env := envMap(nativePathEnv(id, home, unknown))
			if len(env) != 1 || env[localpath.ProtectedPathsEnv] != "[]" {
				t.Errorf("%s with home %q: %v", id, home, env)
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
	for _, id := range []string{"go-sql", "go-duckdb"} {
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
		if id == "go-duckdb" {
			want[homeKey()] = user
		}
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
