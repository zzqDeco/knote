package controlstore

import (
	"fmt"

	"github.com/zzqDeco/knote/internal/protocol"
)

// NormalizeDocumentPath normalizes a user-facing document path (for example
// "eng/payments/rfc.md" or "sources/eng/payments/rfc.md") into:
//   - sourceKey:   canonical "sources/eng/payments/rfc.md"
//   - displayPath: relative  "eng/payments/rfc.md"
//   - folderChain: ["eng", "eng/payments"] (empty if at KB root)
//
// Paths exceeding protocol.MaxFolderDepth (8) or referencing directories/traversal
// fail closed with ErrInvalidInput.
func NormalizeDocumentPath(raw string) (sourceKey string, displayPath string, folderChain []string, err error) {
	sourceKey, displayPath, folderChain, err = protocol.NormalizeDocumentPath(raw)
	if err != nil {
		return "", "", nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return sourceKey, displayPath, folderChain, nil
}

// NormalizeFolderPath normalizes a folder path (for example "eng/payments",
// "eng/payments/", or "sources/eng/payments") into its canonical relative
// directory and ancestor chain (1 <= depth <= protocol.MaxFolderDepth).
func NormalizeFolderPath(raw string) (relFolder string, folderChain []string, err error) {
	relFolder, folderChain, err = protocol.NormalizeFolderPath(raw)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return relFolder, folderChain, nil
}
