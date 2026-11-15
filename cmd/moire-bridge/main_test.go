package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestFindTorExecutablePrefersLinuxBinary(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux PATH ordering only")
	}

	pathDirectory := t.TempDir()
	for _, name := range []string{"tor", "tor.exe"} {
		path := filepath.Join(pathDirectory, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", pathDirectory)

	got, err := findTorExecutable()
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(pathDirectory, "tor")
	if got != want {
		t.Fatalf("findTorExecutable() = %q, want %q", got, want)
	}
}
