//go:build !windows

package objectstore

import (
	"errors"
	"os"
)

func installBlobFileIfAbsent(source, destination string) (bool, error) {
	if _, err := os.Lstat(destination); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err := os.Rename(source, destination); err != nil {
		return false, err
	}
	return true, nil
}

func replaceBlobFile(source, destination string) error {
	return os.Rename(source, destination)
}
