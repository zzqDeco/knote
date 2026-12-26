//go:build windows

package main

import (
	"fmt"
	"io"
)

func runServeCommand(_ []string, _ io.Reader, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "knote serve is supported on Linux and macOS only; on Windows use knote CLI commands against a remote server")
	return 1
}
