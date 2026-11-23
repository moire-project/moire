package tests

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"moire/cwtch"
	"moire/privacy"
)

func TestPortablePathsStayBesideExecutable(t *testing.T) {
	t.Setenv("MOIRE_DATA_DIR", "")
	root, err := os.MkdirTemp(".", ".moire-portable-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Errorf("remove test directory: %v", err)
		}
	})

	executable := filepath.Join(root, "moire.exe")
	paths, err := privacy.EnsurePortablePaths(executable)
	if err != nil {
		t.Fatal(err)
	}
	wantRoot, err := filepath.Abs(filepath.Join(root, "moire-data"))
	if err != nil {
		t.Fatal(err)
	}
	if paths.Root != wantRoot {
		t.Fatalf("portable root = %q, want %q", paths.Root, wantRoot)
	}
	for _, directory := range []string{paths.Root, paths.Profiles, paths.Databases, paths.Tor} {
		info, err := os.Stat(directory)
		if err != nil {
			t.Fatalf("stat portable directory %q: %v", directory, err)
		}
		if !info.IsDir() {
			t.Fatalf("portable path %q is not a directory", directory)
		}
	}
}

func TestPortablePathsAllowExecutableRelativeDataDirectory(t *testing.T) {
	root, err := os.MkdirTemp(".", ".moire-data-dir-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Errorf("remove test directory: %v", err)
		}
	})
	t.Setenv("MOIRE_DATA_DIR", "./data-test2")

	executable := filepath.Join(root, "moire")
	paths, err := privacy.PathsBesideExecutable(executable)
	if err != nil {
		t.Fatal(err)
	}
	wantRoot, err := filepath.Abs(filepath.Join(root, "data-test2"))
	if err != nil {
		t.Fatal(err)
	}
	if paths.Root != wantRoot {
		t.Fatalf("configured data root = %q, want %q", paths.Root, wantRoot)
	}
}

func TestCwtchEngineRequiresCoreAndTorBeforeWritingData(t *testing.T) {
	root, err := os.MkdirTemp(".", ".moire-engine-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Errorf("remove test directory: %v", err)
		}
	})

	executable := filepath.Join(root, "moire.exe")
	engine, err := cwtch.NewEngine(executable, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(context.Background(), "tor.exe"); err != cwtch.ErrCoreUnavailable {
		t.Fatalf("Start error = %v, want %v", err, cwtch.ErrCoreUnavailable)
	}
	if _, err := os.Stat(engine.Paths().Root); !os.IsNotExist(err) {
		t.Fatalf("engine wrote data before a real Cwtch core was configured: %v", err)
	}
	if _, err := engine.ProfileDirectory("../escape"); err == nil {
		t.Fatal("profile traversal ID was accepted")
	}
}
