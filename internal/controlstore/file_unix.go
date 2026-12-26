//go:build !windows

package controlstore

import "os"

func openStateFile(path string) (*os.File, error) {
	return os.Open(path)
}

func replaceStateFile(source, destination string) error {
	return os.Rename(source, destination)
}

func syncStateDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
