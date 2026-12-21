package main

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestSignWorker(t *testing.T) {
	const identity = "Developer ID Application: Example Inc. (TEST)"
	const path = "/build files/worker"
	t.Setenv("GRAI_CODESIGN_IDENTITY", identity)
	for _, platform := range []string{"darwin-amd64", "darwin-arm64"} {
		calls := 0
		err := signWorker(platform, "go-sql", path, func(args ...string) ([]byte, error) {
			calls++
			expected := []string{"--force", "--sign", identity, "--identifier", "com.gaterook.grai.go-sql", "--options", "runtime", "--timestamp", path}
			if calls == 2 {
				expected = []string{"--verify", "--strict", path}
			}
			if !slices.Equal(args, expected) {
				t.Fatalf("%s command %d: %q", platform, calls, args)
			}
			return nil, nil
		})
		if err != nil || calls != 2 {
			t.Fatalf("%s: %d commands, error %v", platform, calls, err)
		}
	}
	unexpected := func(...string) ([]byte, error) { t.Fatal("unexpected signing"); return nil, nil }
	for _, platform := range []string{"", "windows-arm64", "linux-amd64"} {
		if err := signWorker(platform, "other", path, unexpected); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("GRAI_CODESIGN_IDENTITY", "")
	if err := signWorker("darwin-arm64", "go-sql", path, unexpected); err != nil {
		t.Fatal(err)
	}
}

func TestSignWorkerFailsClosed(t *testing.T) {
	t.Setenv("GRAI_CODESIGN_IDENTITY", "example")
	failure := errors.New("codesign failure")
	for _, failAt := range []int{1, 2} {
		calls := 0
		err := signWorker("darwin-amd64", "go-redis", "worker", func(...string) ([]byte, error) {
			calls++
			if calls == failAt {
				return []byte("details"), failure
			}
			return nil, nil
		})
		if calls != failAt || !errors.Is(err, failure) || !strings.Contains(err.Error(), "go-redis") || !strings.Contains(err.Error(), "details") {
			t.Fatalf("failed at %d: %d commands, error %v", failAt, calls, err)
		}
	}
}
