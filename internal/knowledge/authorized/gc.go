package authorized

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/zzqDeco/knote/internal/controlstore"
	"github.com/zzqDeco/knote/internal/objectstore"
	"github.com/zzqDeco/knote/internal/protocol"
)

// DefaultGCMinAge protects in-flight PutDocument writes and active readers from
// concurrent orphan blob reclamation.
const DefaultGCMinAge = time.Hour

// BlobGCOptions configures one grace-window orphan blob garbage collection pass.
type BlobGCOptions struct {
	DryRun bool
	MinAge time.Duration
}

// BlobGCResult captures content-free metrics from a blob garbage collection pass.
type BlobGCResult struct {
	DryRun               bool  `json:"dry_run"`
	MinAgeSeconds        int64 `json:"min_age_seconds"`
	ScannedBlobs         int   `json:"scanned_blobs"`
	ScannedBytes         int64 `json:"scanned_bytes"`
	ProtectedRecentBlobs int   `json:"protected_recent_blobs"`
	OrphanBlobs          int   `json:"orphan_blobs"`
	OrphanBytes          int64 `json:"orphan_bytes"`
	DeletedBlobs         int   `json:"deleted_blobs"`
	ReclaimedBytes       int64 `json:"reclaimed_bytes"`
}

// BlobGarbageCollector sweeps unreferenced content-addressed blobs older than a
// configured grace window while preserving controlstore/objectstore package
// boundaries.
type BlobGarbageCollector struct {
	control  controlstore.Store
	objects  objectstore.Store
	readOnly bool
	now      func() time.Time
}

// NewBlobGarbageCollector constructs a grace-window BlobGarbageCollector.
func NewBlobGarbageCollector(
	control controlstore.Store,
	objects objectstore.Store,
	readOnly bool,
) (*BlobGarbageCollector, error) {
	if control == nil {
		return nil, fmt.Errorf("blob garbage collector requires controlstore.Store")
	}
	if objects == nil {
		return nil, fmt.Errorf("blob garbage collector requires objectstore.Store")
	}
	return &BlobGarbageCollector{
		control:  control,
		objects:  objects,
		readOnly: readOnly,
		now:      time.Now,
	}, nil
}

// Collect runs one TOCTOU-safe mark-and-sweep pass:
//  1. Walk objectstore first and collect candidate blobs strictly older than
//     now - MinAge.
//  2. Query controlstore.ReferencedBlobs AFTER WalkBlobs completes so any blob
//     written and committed during the walk is never mistakenly swept.
//  3. Delete unreferenced candidate blobs (unless DryRun is true).
func (gc *BlobGarbageCollector) Collect(ctx context.Context, opts BlobGCOptions) (BlobGCResult, error) {
	if gc == nil || ctx == nil {
		return BlobGCResult{}, ErrProtectedContentUnavailable
	}
	if err := ctx.Err(); err != nil {
		return BlobGCResult{}, err
	}
	if opts.MinAge < 0 {
		return BlobGCResult{}, fmt.Errorf("%w: min_age must be non-negative", ErrDocumentInvalidInput)
	}
	if !opts.DryRun && gc.readOnly {
		return BlobGCResult{}, ErrReadOnlyInstance
	}

	nowFn := gc.now
	if nowFn == nil {
		nowFn = time.Now
	}
	cutoff := nowFn().UTC().Add(-opts.MinAge)

	result := BlobGCResult{
		DryRun:        opts.DryRun,
		MinAgeSeconds: int64(opts.MinAge / time.Second),
	}

	type candidate struct {
		digest protocol.ContentDigest
		size   int64
	}
	var candidates []candidate

	if err := gc.objects.WalkBlobs(ctx, objectstore.NamespaceBlobs, func(info objectstore.BlobInfo) error {
		result.ScannedBlobs++
		result.ScannedBytes += info.Size
		if info.LastModified.IsZero() || !info.LastModified.Before(cutoff) {
			result.ProtectedRecentBlobs++
			return nil
		}
		candidates = append(candidates, candidate{digest: info.Digest, size: info.Size})
		return nil
	}); err != nil {
		return BlobGCResult{}, fmt.Errorf("walk objectstore blobs: %w", err)
	}

	referenced, err := gc.control.ReferencedBlobs(ctx)
	if err != nil {
		return BlobGCResult{}, fmt.Errorf("read referenced blobs: %w", err)
	}

	sort.Slice(candidates, func(i, j int) bool { return candidates[i].digest < candidates[j].digest })
	for _, c := range candidates {
		if err := ctx.Err(); err != nil {
			return BlobGCResult{}, err
		}
		if _, active := referenced[c.digest]; active {
			continue
		}
		result.OrphanBlobs++
		result.OrphanBytes += c.size
		if opts.DryRun {
			continue
		}
		if err := gc.objects.DeleteBlob(ctx, objectstore.NamespaceBlobs, c.digest); err != nil {
			return result, fmt.Errorf("delete orphan blob %s: %w", c.digest, err)
		}
		result.DeletedBlobs++
		result.ReclaimedBytes += c.size
	}
	return result, nil
}
