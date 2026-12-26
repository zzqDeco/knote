//go:build windows

package objectstore

// Go does not expose a portable directory flush on Windows. Individual blob
// temp files are synced prior to MoveFileEx(MOVEFILE_WRITE_THROUGH).
func syncDir(string) error { return nil }
