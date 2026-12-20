package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestRemoveOtherArchivesKeepsOnlyCurrent(t *testing.T) {
	dir := t.TempDir()
	keep := "grai-1.2.0-darwin-amd64.tar.gz"
	for _, name := range []string{
		keep,
		"grai-1.1.0-darwin-amd64.tar.gz", // earlier build for the same target
		"grai-1.2.0-darwin-arm64.tar.gz", // another architecture
		"grai-1.2.0-windows-amd64.zip",   // another platform
		"checksums.txt",
		".archive-123",
		"notes.txt",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := removeOtherArchives(dir, keep); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	want := []string{".archive-123", "checksums.txt", keep, "notes.txt"}
	if !slices.Equal(got, want) {
		t.Fatalf("files after cleanup = %v, want %v", got, want)
	}
}
