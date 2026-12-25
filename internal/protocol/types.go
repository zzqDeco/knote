package protocol

import "time"

type ArtifactManifest struct {
	Version       int       `json:"version"`
	Workspace     string    `json:"workspace"`
	GeneratedAt   time.Time `json:"generated_at"`
	SourceCount   int       `json:"source_count"`
	DocumentCount int       `json:"document_count"`
	ChunkCount    int       `json:"chunk_count"`
	EntityCount   int       `json:"entity_count"`
	RelationCount int       `json:"relation_count"`
	ClaimCount    int       `json:"claim_count"`
	SummaryCount  int       `json:"summary_count"`
}

type Document struct {
	DocumentID  string    `json:"document_id"`
	Path        string    `json:"path"`
	ContentHash string    `json:"content_hash"`
	Title       string    `json:"title,omitempty"`
	Mtime       time.Time `json:"mtime"`
}

type Chunk struct {
	ChunkID    string `json:"chunk_id"`
	DocumentID string `json:"document_id"`
	Span       [2]int `json:"span"`
	Text       string `json:"text"`
	Hash       string `json:"hash"`
}

type Entity struct {
	EntityID         string   `json:"entity_id"`
	Name             string   `json:"name"`
	Type             string   `json:"type"`
	Aliases          []string `json:"aliases"`
	EvidenceChunkIDs []string `json:"evidence_chunk_ids"`
}

type Relation struct {
	RelationID       string   `json:"relation_id"`
	SubjectID        string   `json:"subject_id"`
	Predicate        string   `json:"predicate"`
	ObjectID         string   `json:"object_id"`
	EvidenceChunkIDs []string `json:"evidence_chunk_ids"`
}

type Claim struct {
	ClaimID          string   `json:"claim_id"`
	Text             string   `json:"text"`
	Confidence       string   `json:"confidence"`
	EvidenceChunkIDs []string `json:"evidence_chunk_ids"`
}

type Summary struct {
	SummaryID        string   `json:"summary_id"`
	Text             string   `json:"text"`
	EvidenceChunkIDs []string `json:"evidence_chunk_ids"`
}

type BuildResult struct {
	Manifest       protocolManifestAlias  `json:"manifest"`
	BundleManifest ArtifactBundleManifest `json:"bundle_manifest,omitempty"`
	Report         string                 `json:"report"`
}

type protocolManifestAlias = ArtifactManifest

type QueryResult struct {
	Answer      string   `json:"answer"`
	Evidence    []string `json:"evidence"`
	Uncertainty string   `json:"uncertainty,omitempty"`
}
