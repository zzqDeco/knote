package repository

import (
	"context"
	"errors"
	"time"

	"github.com/zzqDeco/knote/internal/protocol"
)

var (
	ErrArtifactPublicationStaleBase = errors.New("artifact publication base is stale")
)

// ArtifactPublicationBase identifies the public artifact pointer that a
// candidate was built from. Absent is explicit so an initial publication
// cannot accidentally match an arbitrary current pointer.
type ArtifactPublicationBase struct {
	ProjectionVersion string
	Absent            bool
}

func (b ArtifactPublicationBase) Validate() error {
	if b.Absent {
		if b.ProjectionVersion != "" {
			return errors.New("absent artifact publication base cannot have a projection version")
		}
		return nil
	}
	if b.ProjectionVersion == "" {
		return errors.New("artifact publication base projection version is required")
	}
	return nil
}

type Workspace interface {
	Config(ctx context.Context) (Config, error)

	ListSources(ctx context.Context) ([]Source, error)
	ReadSource(ctx context.Context, path string) ([]byte, error)
}

// ProjectionWorkspace is a workspace that can stage an immutable artifact
// bundle and atomically select it for serving.
type ProjectionWorkspace interface {
	Workspace
	StageArtifacts(ctx context.Context, set ArtifactSet) error
	PublishArtifacts(ctx context.Context, base ArtifactPublicationBase, manifest protocol.ArtifactBundleManifest) error
	ReadCurrentArtifactManifest(ctx context.Context) (protocol.ArtifactBundleManifest, error)
	ReadCurrentProjection(ctx context.Context) ([]byte, error)
}

// SelectedArtifactBundle is an immutable, fully verified serving snapshot.
// Files contains exactly the descriptors declared by Manifest.
type SelectedArtifactBundle struct {
	Manifest protocol.ArtifactBundleManifest
	Files    map[string][]byte
}

// SelectedArtifactMetadata contains only the verified authorization metadata
// needed before an authorization decision. It must not contain evidence bytes.
type SelectedArtifactMetadata struct {
	Manifest       protocol.ArtifactBundleManifest
	ProjectionJSON []byte
}

// SelectedArtifactReader separates pre-authorization metadata from the full
// selected bundle while keeping both reads coherent and independently verified.
type SelectedArtifactReader interface {
	ReadCurrentArtifactMetadata(context.Context) (SelectedArtifactMetadata, error)
	ReadCurrentArtifactBundle(context.Context) (SelectedArtifactBundle, error)
}

// SelectedArtifactPointerReader provides a lightweight read of the current
// serving pointer so caches can verify bundle currency without reading
// manifest or projection payloads on warm hits.
type SelectedArtifactPointerReader interface {
	ReadCurrentArtifactPointer(context.Context) (protocol.ArtifactCurrentPointer, error)
}

type Versions interface {
	Status(ctx context.Context) (Status, error)
}

type Config struct {
	Workspace string          `yaml:"workspace"`
	Knowledge KnowledgeConfig `yaml:"knowledge,omitempty"`
}

type KnowledgeConfig struct {
	Namespace string `yaml:"namespace,omitempty"`
}

type Source struct {
	Path    string
	Size    int64
	ModTime time.Time
}

type ArtifactSet struct {
	Manifest                protocol.ArtifactManifest
	BundleManifest          protocol.ArtifactBundleManifest
	ProjectionJSON          []byte
	ProjectionResourceCount int
	Documents               []protocol.Document
	Chunks                  []protocol.Chunk
	Entities                []protocol.Entity
	Relations               []protocol.Relation
	Claims                  []protocol.Claim
	GraphBindings           []protocol.GraphResourceBinding
	ClaimBindings           []protocol.ClaimTripleBinding
	Embeddings              []protocol.EmbeddingRecord
	Summaries               []protocol.Summary
	SchemaYAML              string
	BuildReport             string
}

type Status struct {
	Branch string
	Dirty  bool
	Raw    string
}
