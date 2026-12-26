//go:build windows

package objectstore

import (
	"errors"

	"golang.org/x/sys/windows"
)

func installBlobFileIfAbsent(source, destination string) (bool, error) {
	sourcePath, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return false, err
	}
	destinationPath, err := windows.UTF16PtrFromString(destination)
	if err != nil {
		return false, err
	}
	if err := windows.MoveFileEx(sourcePath, destinationPath, windows.MOVEFILE_WRITE_THROUGH); err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func replaceBlobFile(source, destination string) error {
	sourcePath, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return err
	}
	destinationPath, err := windows.UTF16PtrFromString(destination)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(
		sourcePath,
		destinationPath,
		windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH,
	)
}
