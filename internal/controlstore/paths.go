package controlstore

import (
	"fmt"
	"path"
	"strings"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/protocol"
)

// NormalizeDocumentPath normalizes a user-facing document path (for example
// "eng/payments/rfc.md" or "sources/eng/payments/rfc.md") into:
//   - sourceKey:   canonical "sources/eng/payments/rfc.md"
//   - displayPath: relative  "eng/payments/rfc.md"
//   - folderChain: ["eng", "eng/payments"] (empty if at KB root)
//
// Paths exceeding authz.MaxFolderDepth (8) or referencing directories/traversal
// fail closed with ErrInvalidInput.
func NormalizeDocumentPath(raw string) (sourceKey string, displayPath string, folderChain []string, err error) {
	if strings.TrimSpace(raw) == "" {
		return "", "", nil, fmt.Errorf("%w: document path is empty", ErrInvalidInput)
	}
	if strings.HasSuffix(raw, "/") {
		return "", "", nil, fmt.Errorf("%w: document path %q must not end with '/'", ErrInvalidInput, raw)
	}
	normalized, err := protocol.NormalizeQueryPathPrefix(raw)
	if err != nil {
		return "", "", nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if strings.HasSuffix(normalized, "/") || normalized == "sources" {
		return "", "", nil, fmt.Errorf("%w: document path %q must reference a file", ErrInvalidInput, raw)
	}
	rel := strings.TrimPrefix(normalized, "sources/")
	if rel == "" || rel == normalized {
		return "", "", nil, fmt.Errorf("%w: document path %q must lie under sources/", ErrInvalidInput, raw)
	}

	dir := path.Dir(rel)
	var chain []string
	if dir != "." && dir != "" {
		segments := strings.Split(dir, "/")
		if len(segments) > authz.MaxFolderDepth {
			return "", "", nil, fmt.Errorf(
				"%w: document path %q folder depth %d exceeds max %d",
				ErrInvalidInput, raw, len(segments), authz.MaxFolderDepth,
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
// directory and ancestor chain (1 <= depth <= authz.MaxFolderDepth).
func NormalizeFolderPath(raw string) (relFolder string, folderChain []string, err error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil, fmt.Errorf("%w: folder path is empty", ErrInvalidInput)
	}
	normalized, err := protocol.NormalizeQueryPathPrefix(raw)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	trimmed := strings.TrimSuffix(normalized, "/")
	if trimmed == "" || trimmed == "sources" {
		return "", nil, fmt.Errorf("%w: folder path %q must specify a subdirectory", ErrInvalidInput, raw)
	}
	rel := strings.TrimPrefix(trimmed, "sources/")
	if rel == "" || rel == trimmed {
		return "", nil, fmt.Errorf("%w: folder path %q must lie under sources/", ErrInvalidInput, raw)
	}
	segments := strings.Split(rel, "/")
	if len(segments) > authz.MaxFolderDepth {
		return "", nil, fmt.Errorf(
			"%w: folder path %q depth %d exceeds max %d",
			ErrInvalidInput, raw, len(segments), authz.MaxFolderDepth,
		)
	}
	chain := make([]string, len(segments))
	for i := range segments {
		chain[i] = strings.Join(segments[:i+1], "/")
	}
	return rel, chain, nil
}
