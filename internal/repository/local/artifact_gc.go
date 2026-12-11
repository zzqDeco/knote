package local

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zzqDeco/knote/internal/protocol"
)

type artifactBundleCandidate struct {
	name      string
	timestamp time.Time
}

// PruneOldArtifactBundles removes obsolete immutable bundle directories under
// artifacts/bundles while always preserving the active serving bundle referenced
// by artifacts/current.json and up to retain newest bundles total (counting the
// active bundle as one kept slot). When retain <= 0, GC is disabled and 0, nil
// is returned without removing any bundles.
func (s Store) PruneOldArtifactBundles(ctx context.Context, retain int) (int, error) {
	if ctx == nil {
		return 0, fmt.Errorf("artifact bundle gc requires a context")
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if retain <= 0 {
		return 0, nil
	}

	artifactsDir := filepath.Join(s.workspace, "artifacts")
	if err := validateArtifactBundleDirectory(artifactsDir); errors.Is(err, os.ErrNotExist) {
		return 0, nil
	} else if err != nil {
		return 0, fmt.Errorf("validate artifacts directory before pruning: %w", err)
	}
	bundlesDir := filepath.Join(artifactsDir, "bundles")
	if err := validateArtifactBundleDirectory(bundlesDir); errors.Is(err, os.ErrNotExist) {
		return 0, nil
	} else if err != nil {
		return 0, fmt.Errorf("validate artifact bundles before pruning: %w", err)
	}

	publicationLock, err := acquireArtifactPublicationLock(ctx, artifactsDir)
	if err != nil {
		return 0, err
	}
	defer publicationLock.release()
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	if err := validateArtifactBundleDirectory(bundlesDir); errors.Is(err, os.ErrNotExist) {
		return 0, nil
	} else if err != nil {
		return 0, fmt.Errorf("validate artifact bundles before pruning: %w", err)
	}

	currentPath := filepath.Join(artifactsDir, "current.json")
	if err := validateArtifactFileDestination(currentPath); err != nil {
		return 0, err
	}
	pointer, err := readArtifactCurrentPointer(currentPath)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}

	entries, err := os.ReadDir(bundlesDir)
	if err != nil {
		return 0, err
	}
	candidates := make([]artifactBundleCandidate, 0, len(entries))
	hasActive := false
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		bundlePath := filepath.Join(bundlesDir, name)
		info, err := os.Lstat(bundlePath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return 0, err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			if name == pointer.ProjectionID {
				return 0, fmt.Errorf("active artifact bundle path is not a real directory: %s", bundlePath)
			}
			continue
		}
		if name == pointer.ProjectionID {
			hasActive = true
		}
		candidates = append(candidates, artifactBundleCandidate{
			name:      name,
			timestamp: artifactBundleTimestamp(bundlePath, info),
		})
	}

	sort.Slice(candidates, func(i, j int) bool {
		if !candidates[i].timestamp.Equal(candidates[j].timestamp) {
			return candidates[i].timestamp.After(candidates[j].timestamp)
		}
		return candidates[i].name > candidates[j].name
	})

	keepSlots := max(retain, 1)
	keep := make(map[string]bool, keepSlots)
	if hasActive {
		keep[pointer.ProjectionID] = true
	}
	for _, candidate := range candidates {
		if len(keep) >= keepSlots {
			break
		}
		keep[candidate.name] = true
	}

	pruned := 0
	for _, candidate := range candidates {
		if keep[candidate.name] {
			continue
		}
		if err := os.RemoveAll(filepath.Join(bundlesDir, candidate.name)); err != nil {
			return pruned, fmt.Errorf("remove obsolete artifact bundle %q: %w", candidate.name, err)
		}
		pruned++
	}
	if pruned > 0 {
		if err := syncArtifactDirectory(bundlesDir); err != nil {
			return pruned, err
		}
	}
	return pruned, nil
}

func artifactBundleTimestamp(bundleDir string, dirInfo os.FileInfo) time.Time {
	manifestPath := filepath.Join(bundleDir, bundleManifestName)
	info, err := os.Lstat(manifestPath)
	if err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular() {
		if data, readErr := os.ReadFile(manifestPath); readErr == nil {
			var manifest protocol.ArtifactBundleManifest
			if json.Unmarshal(data, &manifest) == nil && !manifest.Compatibility.GeneratedAt.IsZero() {
				return manifest.Compatibility.GeneratedAt.UTC()
			}
		}
	}
	return dirInfo.ModTime().UTC()
}
