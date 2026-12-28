package protocol

import (
	"errors"
	"fmt"
	"path"
	"strings"
)

// MaxFolderDepth is the maximum supported directory nesting depth under
// sources/ in the acyclic stratified OpenFGA 1.1 folder DAG.
const MaxFolderDepth = 8

// ErrInvalidDocumentPath indicates a malformed or disallowed document or
// folder path (empty, traversal, trailing slash on file, or exceeding
// MaxFolderDepth).
var ErrInvalidDocumentPath = errors.New("invalid document path")

// NormalizeDocumentPath normalizes a user-facing document path (for example
// "eng/payments/rfc.md" or "sources/eng/payments/rfc.md") into:
//   - sourceKey:   canonical "sources/eng/payments/rfc.md"
//   - displayPath: relative  "eng/payments/rfc.md"
//   - folderChain: ["eng", "eng/payments"] (empty if at KB root)
//
// Paths exceeding MaxFolderDepth (8) or referencing directories/traversal
// fail closed with ErrInvalidDocumentPath.
func NormalizeDocumentPath(raw string) (sourceKey string, displayPath string, folderChain []string, err error) {
	if strings.TrimSpace(raw) == "" {
		return "", "", nil, fmt.Errorf("%w: document path is empty", ErrInvalidDocumentPath)
	}
	if strings.HasSuffix(raw, "/") {
		return "", "", nil, fmt.Errorf("%w: document path %q must not end with '/'", ErrInvalidDocumentPath, raw)
	}
	normalized, err := NormalizeQueryPathPrefix(raw)
	if err != nil {
		return "", "", nil, fmt.Errorf("%w: %v", ErrInvalidDocumentPath, err)
	}
	if strings.HasSuffix(normalized, "/") || normalized == "sources" {
		return "", "", nil, fmt.Errorf("%w: document path %q must reference a file", ErrInvalidDocumentPath, raw)
	}
	rel := strings.TrimPrefix(normalized, "sources/")
	if rel == "" || rel == normalized {
		return "", "", nil, fmt.Errorf("%w: document path %q must lie under sources/", ErrInvalidDocumentPath, raw)
	}

	dir := path.Dir(rel)
	var chain []string
	if dir != "." && dir != "" {
		segments := strings.Split(dir, "/")
		if len(segments) > MaxFolderDepth {
			return "", "", nil, fmt.Errorf(
				"%w: document path %q folder depth %d exceeds max %d",
				ErrInvalidDocumentPath, raw, len(segments), MaxFolderDepth,
			)
		}
		chain = make([]string, len(segments))
		for i := range segments {
			chain[i] = strings.Join(segments[:i+1], "/")
		}
	}
	return normalized, rel, chain, nil
}

// NormalizeFolderPath normalizes a folder path (for example "eng/payments",
// "eng/payments/", or "sources/eng/payments") into its canonical relative
// directory and ancestor chain (1 <= depth <= MaxFolderDepth).
func NormalizeFolderPath(raw string) (relFolder string, folderChain []string, err error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil, fmt.Errorf("%w: folder path is empty", ErrInvalidDocumentPath)
	}
	normalized, err := NormalizeQueryPathPrefix(raw)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrInvalidDocumentPath, err)
	}
	trimmed := strings.TrimSuffix(normalized, "/")
	if trimmed == "" || trimmed == "sources" {
		return "", nil, fmt.Errorf("%w: folder path %q must specify a subdirectory", ErrInvalidDocumentPath, raw)
	}
	rel := strings.TrimPrefix(trimmed, "sources/")
	if rel == "" || rel == trimmed {
		return "", nil, fmt.Errorf("%w: folder path %q must lie under sources/", ErrInvalidDocumentPath, raw)
	}
	segments := strings.Split(rel, "/")
	if len(segments) > MaxFolderDepth {
		return "", nil, fmt.Errorf(
			"%w: folder path %q depth %d exceeds max %d",
			ErrInvalidDocumentPath, raw, len(segments), MaxFolderDepth,
		)
	}
	chain := make([]string, len(segments))
	for i := range segments {
		chain[i] = strings.Join(segments[:i+1], "/")
	}
	return rel, chain, nil
}
