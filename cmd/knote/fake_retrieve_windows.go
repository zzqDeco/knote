//go:build windows

package main

import (
	"fmt"
	"io"
)

func runFakeRetrieve(_ string, _ int, _ string, _, _ bool, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "knote retrieve --fake is not included in the Windows thin client; query a remote server with --endpoint")
	return 1
}
