package local

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
)

type gitClient struct {
	workspace string
}

var runtimeOnlyPaths = []string{".knote/cache", ".knote/openfga_structural_state.json", ".knote/cluster_state.json"}

func (c gitClient) Branch(ctx context.Context) string {
	out, err := c.git(ctx, "branch", "--show-current")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

func (c gitClient) Dirty(ctx context.Context) bool {
	out, err := c.git(ctx, "status", "--porcelain=v1", "-z")
	if err != nil {
		return false
	}
	return porcelainZHasNonRuntimeChanges(out)
}

func (c gitClient) Status(ctx context.Context) (string, error) {
	return c.git(ctx, "status", "--short", "--branch")
}

func (c gitClient) git(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = c.workspace
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func porcelainZHasNonRuntimeChanges(out string) bool {
	if out == "" {
		return false
	}
	entries := strings.Split(out, "\x00")
	for i := 0; i < len(entries); i++ {
		entry := entries[i]
		if entry == "" {
			continue
		}
		if len(entry) < 4 || entry[2] != ' ' {
			return true
		}
		path := entry[3:]
		if !isRuntimeOnlyPath(path) {
			return true
		}
		isRenameOrCopy := entry[0] == 'R' || entry[0] == 'C' || entry[1] == 'R' || entry[1] == 'C'
		if isRenameOrCopy {
			i++
			if i >= len(entries) || entries[i] == "" || !isRuntimeOnlyPath(entries[i]) {
				return true
			}
		}
	}
	return false
}

func isRuntimeOnlyPath(path string) bool {
	normalized := strings.TrimRight(filepath.ToSlash(path), "/")
	if normalized == "" {
		return false
	}
	for _, prefix := range runtimeOnlyPaths {
		if normalized == prefix || strings.HasPrefix(normalized, prefix+"/") {
			return true
		}
	}
	return false
}
