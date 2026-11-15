package privacy

import (
	"fmt"
	"os"
	"path/filepath"
)

type Paths struct {
	Root      string
	Profiles  string
	Databases string
	Tor       string
}

func PathsBesideExecutable(executablePath string) (Paths, error) {
	if executablePath == "" {
		return Paths{}, fmt.Errorf("executable path is required")
	}

	absolutePath, err := filepath.Abs(executablePath)
	if err != nil {
		return Paths{}, fmt.Errorf("resolve executable path: %w", err)
	}
	executableDirectory := filepath.Dir(absolutePath)
	root := filepath.Join(executableDirectory, "data")
	if dataDirectory := os.Getenv("MOIRE_DATA_DIR"); dataDirectory != "" {
		if !filepath.IsAbs(dataDirectory) {
			dataDirectory = filepath.Join(executableDirectory, dataDirectory)
		}
		root, err = filepath.Abs(dataDirectory)
		if err != nil {
			return Paths{}, fmt.Errorf("resolve MOIRE_DATA_DIR: %w", err)
		}
	}

	return Paths{
		Root:      root,
		Profiles:  filepath.Join(root, "profiles"),
		Databases: filepath.Join(root, "databases"),
		Tor:       filepath.Join(root, "tor"),
	}, nil
}

func EnsurePortablePaths(executablePath string) (Paths, error) {
	paths, err := PathsBesideExecutable(executablePath)
	if err != nil {
		return Paths{}, err
	}

	for _, directory := range []string{paths.Root, paths.Profiles, paths.Databases, paths.Tor} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			return Paths{}, fmt.Errorf("create portable data directory %q: %w", directory, err)
		}
	}
	return paths, nil
}
