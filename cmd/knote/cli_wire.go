package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/zzqDeco/knote/internal/protocol"
)

const (
	permissionedFakeEnv      = "KNOTE_FAKE"
	permissionedPrincipalEnv = "KNOTE_PERMISSIONED_PRINCIPAL"
	adminTokenEnv            = "KNOTE_ADMIN_TOKEN"
	remoteEndpointEnv        = "KNOTE_ENDPOINT"
	remoteTokenEnv           = "KNOTE_TOKEN"

	defaultCLIGCMinAge     = time.Hour
	permRelationRestricted = "restricted"
	permWildcardUser       = "user:*"
)

func requiredPermissionedEnv(name string) (string, error) {
	value, ok := os.LookupEnv(name)
	if !ok || value == "" || value != strings.TrimSpace(value) {
		return "", fmt.Errorf("%s must contain a non-empty value", name)
	}
	return value, nil
}

type cliFolderSummary struct {
	Path  string `json:"path"`
	Depth int    `json:"depth"`
}

type cliDocumentSummary struct {
	Path          string    `json:"path"`
	SourceKey     string    `json:"source_key"`
	DocID         string    `json:"doc_id"`
	Title         string    `json:"title"`
	FolderPath    string    `json:"folder_path,omitempty"`
	ETag          string    `json:"etag"`
	ContentDigest string    `json:"content_digest"`
	SizeBytes     int64     `json:"size_bytes"`
	ChunkCount    int       `json:"chunk_count"`
	UpdatedBy     string    `json:"updated_by,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type cliListDocumentsResult struct {
	PathPrefix string               `json:"path_prefix,omitempty"`
	Folders    []cliFolderSummary   `json:"folders"`
	Documents  []cliDocumentSummary `json:"documents"`
}

type cliReadDocumentResult struct {
	Path          string          `json:"path"`
	SourceKey     string          `json:"source_key"`
	DocID         string          `json:"doc_id"`
	Revision      int64           `json:"revision,omitempty"`
	Title         string          `json:"title"`
	ETag          string          `json:"etag"`
	ContentDigest string          `json:"content_digest"`
	SizeBytes     int64           `json:"size_bytes"`
	TotalLines    int             `json:"total_lines"`
	LineSpan      [2]int          `json:"line_span"`
	Headings      []string        `json:"headings"`
	Content       string          `json:"content"`
	Frontmatter   json.RawMessage `json:"frontmatter,omitempty"`
	UpdatedBy     string          `json:"updated_by,omitempty"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

type cliDocumentRevisionSummary struct {
	Revision      int64     `json:"revision"`
	DocID         string    `json:"doc_id"`
	Path          string    `json:"path"`
	Title         string    `json:"title"`
	ETag          string    `json:"etag"`
	ContentDigest string    `json:"content_digest"`
	SizeBytes     int64     `json:"size_bytes"`
	Operation     string    `json:"operation"`
	UpdatedBy     string    `json:"updated_by,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

type cliListRevisionsResult struct {
	Path      string                       `json:"path"`
	DocID     string                       `json:"doc_id"`
	Revisions []cliDocumentRevisionSummary `json:"revisions"`
}

type cliDocumentTextEdit struct {
	OldText    string `json:"old_text"`
	NewText    string `json:"new_text"`
	ReplaceAll bool   `json:"replace_all,omitempty"`
}

type cliPutDocumentResult struct {
	Created         bool      `json:"created"`
	Path            string    `json:"path"`
	SourceKey       string    `json:"source_key"`
	DocID           string    `json:"doc_id"`
	Title           string    `json:"title"`
	ETag            string    `json:"etag"`
	ContentDigest   string    `json:"content_digest"`
	SizeBytes       int64     `json:"size_bytes"`
	ChunkCount      int       `json:"chunk_count"`
	CrossClaimCount int       `json:"cross_claim_count"`
	CatalogRevision int64     `json:"catalog_revision"`
	AuthzEpoch      int64     `json:"authz_epoch"`
	UpdatedBy       string    `json:"updated_by,omitempty"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type cliDeleteDocumentResult struct {
	Deleted         bool   `json:"deleted"`
	Path            string `json:"path"`
	SourceKey       string `json:"source_key"`
	DocID           string `json:"doc_id"`
	CatalogRevision int64  `json:"catalog_revision"`
	AuthzEpoch      int64  `json:"authz_epoch"`
}

type cliPermissionEntry struct {
	Relation  string    `json:"relation"`
	Subject   string    `json:"subject"`
	GrantedBy string    `json:"granted_by,omitempty"`
	GrantedAt time.Time `json:"granted_at,omitempty"`
}

type cliPermissionGrantInput struct {
	Relation string `json:"relation"`
	Subject  string `json:"subject"`
}

type cliUpdatePermissionsRequest struct {
	TargetType string                    `json:"target_type"`
	Target     string                    `json:"target,omitempty"`
	Grants     []cliPermissionGrantInput `json:"grants,omitempty"`
	Revokes    []cliPermissionGrantInput `json:"revokes,omitempty"`
}

type cliPermissionsResult struct {
	TargetType string               `json:"target_type"`
	Target     string               `json:"target"`
	ObjectRef  string               `json:"object_ref"`
	Restricted bool                 `json:"restricted"`
	Grants     []cliPermissionEntry `json:"grants"`
	AuthzEpoch int64                `json:"authz_epoch,omitempty"`
}

type cliBlobGCResult struct {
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

type cliGeneratePathClaimBinding struct {
	ParentResourceID protocol.ResourceID        `json:"parent_resource_id"`
	ClaimResourceID  protocol.ResourceID        `json:"claim_resource_id"`
	ObjectResourceID protocol.ResourceID        `json:"object_resource_id"`
	PredicateKey     protocol.ClaimPredicateKey `json:"predicate_key"`
}

type cliGeneratePath struct {
	Resources     []protocol.ResourceHandle     `json:"resources"`
	ClaimBindings []cliGeneratePathClaimBinding `json:"claim_bindings"`
}

type cliRetrievePayload struct {
	Mode                  string                   `json:"mode"`
	ProjectionVersion     string                   `json:"projection_version"`
	VisibilityFingerprint string                   `json:"visibility_fingerprint"`
	EvidencePackage       protocol.EvidencePackage `json:"evidence_package"`
	Paths                 []cliGeneratePath        `json:"paths,omitempty"`
}
