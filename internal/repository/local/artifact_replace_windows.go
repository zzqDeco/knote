//go:build windows

package local

import "os"

func replaceArtifactFile(source, destination string) error {
	_ = os.Remove(destination)
	return os.Rename(source, destination)
}
