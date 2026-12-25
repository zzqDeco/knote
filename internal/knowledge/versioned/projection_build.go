package versioned

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/zzqDeco/knote/internal/catalog"
	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/internal/repository"
)

const (
	localTenantID             = "local"
	localSecurityDomain       = "local"
	projectionSchema          = "artifact-bundle-v3"
	defaultKnowledgeNamespace = "KnoteKB"
)

type loadedSource struct {
	source repository.Source
	data   []byte
	digest protocol.ContentDigest
}

type embeddingBuildStats struct {
	Model    string
	Count    int
	Reused   int
	Computed int
}

type projectionBuild struct {
	base             catalog.Projection
	publicationBase  repository.ArtifactPublicationBase
	nonBlankDocCount int
	embeddings       embeddingBuildStats
	noop             bool
}

// MaterializationAuthorizationScope is the trusted workspace boundary used
// when a confirmed permissioned build writes derived artifact security records.
type MaterializationAuthorizationScope struct {
	TenantID        string
	KnowledgeBaseID string
	ACLWatermark    string
}

func (s service) prepareArtifactProjection(ctx context.Context) (repository.ArtifactSet, projectionBuild, error) {
	sources, err := s.repo.ListSources(ctx)
	if err != nil {
		return repository.ArtifactSet{}, projectionBuild{}, err
	}
	if len(sources) == 0 {
		return repository.ArtifactSet{}, projectionBuild{}, fmt.Errorf("sources directory not found or contains no .md/.txt files")
	}
	sort.Slice(sources, func(i, j int) bool { return sources[i].Path < sources[j].Path })
	cfg, err := s.repo.Config(ctx)
	if err != nil {
		return repository.ArtifactSet{}, projectionBuild{}, err
	}
	loaded := make([]loadedSource, 0, len(sources))
	for _, source := range sources {
		data, err := s.repo.ReadSource(ctx, source.Path)
		if err != nil {
			return repository.ArtifactSet{}, projectionBuild{}, err
		}
		loaded = append(loaded, loadedSource{source: source, data: data, digest: protocol.NewContentDigest(string(data))})
	}
	nonBlankDocCount := 0
	for _, item := range loaded {
		if strings.TrimSpace(string(item.data)) == "" {
			continue
		}
		nonBlankDocCount++
	}
	if nonBlankDocCount == 0 {
		return repository.ArtifactSet{}, projectionBuild{}, fmt.Errorf("sources contain no non-blank content")
	}

	materializationScope, err := ResolveMaterializationAuthorizationScope(s.workspace, cfg)
	if err != nil {
		return repository.ArtifactSet{}, projectionBuild{}, err
	}
	namespaceBase := materializationScope.KnowledgeBaseID
	scope := catalog.Scope{
		TenantID: materializationScope.TenantID, KnowledgeBaseID: materializationScope.KnowledgeBaseID,
	}
	snapshotVersion, err := sourceSnapshotVersion(scope, loaded)
	if err != nil {
		return repository.ArtifactSet{}, projectionBuild{}, err
	}
	aclVersion := materializationScope.ACLWatermark
	embeddingModel := ""
	if s.embedder != nil {
		embeddingModel = strings.TrimSpace(s.embedder.Model())
		if err := protocol.ValidateEmbeddingModel(embeddingModel); err != nil {
			return repository.ArtifactSet{}, projectionBuild{}, fmt.Errorf("build embedder model: %w", err)
		}
	}
	buildConfigVersion, err := nativeBuildConfigVersion(scope.KnowledgeBaseID, embeddingModel)
	if err != nil {
		return repository.ArtifactSet{}, projectionBuild{}, err
	}
	materializationAuthorization, permissionedMaterialization, err := derivedArtifactMaterializationAuthorization(
		ctx, scope, aclVersion,
	)
	if err != nil {
		return repository.ArtifactSet{}, projectionBuild{}, err
	}
	if permissionedMaterialization {
		buildConfigVersion = permissionedDerivedBuildConfigVersion(
			buildConfigVersion, materializationAuthorization,
		)
	}
	snapshotDocuments := make([]catalog.SourceDocumentSnapshot, 0, len(loaded))
	documentIDs := make(map[string]protocol.ResourceID, len(loaded))
	documentEntityIDs := make(map[string]protocol.ResourceID, len(loaded))
	for _, item := range loaded {
		documentID, err := protocol.NewStableResourceID(scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceDocument, item.source.Path)
		if err != nil {
			return repository.ArtifactSet{}, projectionBuild{}, err
		}
		documentEntityID, err := protocol.NewStableResourceID(
			scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceEntity, item.source.Path+"#entity:document",
		)
		if err != nil {
			return repository.ArtifactSet{}, projectionBuild{}, err
		}
		documentIDs[item.source.Path] = documentID
		documentEntityIDs[item.source.Path] = documentEntityID
		snapshotDocuments = append(snapshotDocuments, catalog.SourceDocumentSnapshot{
			SourceKey: item.source.Path, SourceVersion: snapshotVersion, ContentDigest: item.digest,
			ACLVersion: aclVersion, AuthorizationObject: "document:" + string(documentID),
			Sensitivity: catalog.SensitivityInternal, SecurityDomain: localSecurityDomain,
		})
	}
	knownSourcePaths, uniqueBasenames := buildUniqueBasenameIndex(loaded)
	snapshot, err := catalog.NewSourceSnapshot(scope, "workspace", snapshotVersion, localSecurityDomain, snapshotDocuments)
	if err != nil {
		return repository.ArtifactSet{}, projectionBuild{}, err
	}
	projectionVersion, err := canonicalProjectionVersion(
		scope,
		snapshot.Ref(),
		aclVersion,
		buildConfigVersion,
		protocol.GraphBindingContractVersion,
	)
	if err != nil {
		return repository.ArtifactSet{}, projectionBuild{}, err
	}
	versions := func(content string) protocol.ResourceVersions {
		return protocol.ResourceVersions{
			Source: snapshotVersion, Content: content, ACL: aclVersion,
			Index: "index_" + projectionVersion, Graph: "graph_" + projectionVersion,
			Projection: projectionVersion,
		}
	}
	partOfPredicate, err := protocol.NewClaimPredicateKey(string(protocol.ClaimPredicatePartOf))
	if err != nil {
		return repository.ArtifactSet{}, projectionBuild{}, err
	}

	var set repository.ArtifactSet
	reusableChunks := s.loadReusableDocumentChunks(ctx, scope)
	resources := make([]catalog.ResourceMetadata, 0)
	artifactDependencyIDs := make([]protocol.ResourceID, 0, len(loaded))
	artifactSupportResources := make([]protocol.DerivedArtifactResourceIdentity, 0, len(loaded))
	for _, source := range loaded {
		documentID := documentIDs[source.source.Path]
		parsedDoc := parseMarkdownDocument(string(source.data), source.source.Path, defaultMarkdownChunkLimit)
		documentMetadata, err := catalog.NewResourceMetadata(
			scope, protocol.ResourceDocument, source.source.Path, "document:"+string(documentID), documentID,
			source.digest, versions("content_"+strings.TrimPrefix(string(source.digest), "sha256:")[:24]),
			catalog.SensitivityInternal, localSecurityDomain,
		)
		if err != nil {
			return repository.ArtifactSet{}, projectionBuild{}, err
		}
		resources = append(resources, documentMetadata)
		artifactDependencyIDs = append(artifactDependencyIDs, documentID)
		artifactSupportResources = append(artifactSupportResources, derivedArtifactSecurityIdentity(documentMetadata))
		doc := protocol.Document{
			DocumentID: string(documentID), Path: source.source.Path,
			ContentHash: strings.TrimPrefix(string(source.digest), "sha256:")[:16],
			Title:       parsedDoc.title, Mtime: time.Unix(0, 0).UTC(),
		}
		set.Documents = append(set.Documents, doc)
		documentRef := catalog.DocumentVersionRef{
			ResourceID: documentID, SourceVersion: documentMetadata.Versions.Source,
			ContentVersion: documentMetadata.Versions.Content, ACLVersion: documentMetadata.Versions.ACL,
			ProjectionVersion: documentMetadata.Versions.Projection,
		}
		documentEntityKey := source.source.Path + "#entity:document"
		documentEntityID := documentEntityIDs[source.source.Path]
		var chunks []chunk
		if reused, ok := reusableChunks[source.source.Path]; ok && reused.digest == source.digest && len(reused.chunks) > 0 {
			chunks = reused.chunks
		} else {
			chunks = parsedDoc.chunks
		}
		evidenceChunkIDs := make([]string, 0, len(chunks))
		entityDependencies := make([]protocol.ResourceID, 0, len(chunks))
		for ordinal, chunk := range chunks {
			chunkKey := fmt.Sprintf("%s#chunk:%d", source.source.Path, ordinal)
			chunkID, err := protocol.NewStableResourceID(scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceChunk, chunkKey)
			if err != nil {
				return repository.ArtifactSet{}, projectionBuild{}, err
			}
			chunkDigest := protocol.NewContentDigest(chunk.text)
			chunkMetadata, err := catalog.NewResourceMetadata(
				scope, protocol.ResourceChunk, chunkKey, documentMetadata.AuthorizationObject, documentID,
				chunkDigest, versions("content_"+strings.TrimPrefix(string(chunkDigest), "sha256:")[:24]),
				catalog.SensitivityInternal, localSecurityDomain,
			)
			if err != nil {
				return repository.ArtifactSet{}, projectionBuild{}, err
			}
			chunkMetadata.Dependencies = []protocol.ResourceID{documentID}
			resources = append(resources, chunkMetadata)
			artifactDependencyIDs = append(artifactDependencyIDs, chunkID)
			artifactSupportResources = append(artifactSupportResources, derivedArtifactSecurityIdentity(chunkMetadata))
			entityDependencies = append(entityDependencies, chunkID)
			item := protocol.Chunk{
				ChunkID: string(chunkID), DocumentID: string(documentID), Span: chunk.span,
				LineSpan: chunk.lineSpan, HeadingPath: chunk.headingPath,
				Text: chunk.text, Hash: strings.TrimPrefix(string(chunkDigest), "sha256:")[:16],
			}
			set.Chunks = append(set.Chunks, item)
			evidenceChunkIDs = append(evidenceChunkIDs, item.ChunkID)

			claimText := compactClaim(item.Text)
			chunkEntityKey := chunkKey + "#entity:statement"
			chunkEntityID, err := protocol.NewStableResourceID(
				scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceEntity, chunkEntityKey,
			)
			if err != nil {
				return repository.ArtifactSet{}, projectionBuild{}, err
			}
			chunkEntityMetadata, err := catalog.NewResourceMetadata(
				scope, protocol.ResourceEntity, chunkEntityKey, "entity:"+string(chunkEntityID), chunkEntityID,
				chunkDigest, versions("content_"+strings.TrimPrefix(string(chunkDigest), "sha256:")[:24]),
				catalog.SensitivityInternal, localSecurityDomain,
			)
			if err != nil {
				return repository.ArtifactSet{}, projectionBuild{}, err
			}
			chunkEntityMetadata.Dependencies = []protocol.ResourceID{chunkID}
			resources = append(resources, chunkEntityMetadata)
			set.Entities = append(set.Entities, protocol.Entity{
				EntityID: string(chunkEntityID), Name: item.Text, Type: "Statement",
				Aliases: []string{chunkKey}, EvidenceChunkIDs: []string{item.ChunkID},
			})

			claimKey := chunkKey + "#claim:part-of-document"
			claimID, err := protocol.NewStableResourceID(scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceClaim, claimKey)
			if err != nil {
				return repository.ArtifactSet{}, projectionBuild{}, err
			}
			claimMetadata, err := catalog.NewResourceMetadata(
				scope, protocol.ResourceClaim, claimKey, "claim:"+string(claimID), claimID,
				protocol.NewContentDigest(claimText), versions("content_"+fullHash([]byte(claimText))[:24]),
				catalog.SensitivityInternal, localSecurityDomain,
			)
			if err != nil {
				return repository.ArtifactSet{}, projectionBuild{}, err
			}
			claimMetadata.Dependencies = []protocol.ResourceID{
				documentID, chunkID, chunkEntityID, documentEntityID,
			}
			sort.Slice(claimMetadata.Dependencies, func(i, j int) bool {
				return claimMetadata.Dependencies[i] < claimMetadata.Dependencies[j]
			})
			claimMetadata.ClaimRecord = &catalog.ClaimProjectionRecord{
				BindingState:      catalog.ClaimBindingSourceBacked,
				SubjectResourceID: chunkEntityID,
				PredicateKey:      partOfPredicate,
				ObjectResourceID:  documentEntityID,
				SourceDocument:    documentRef,
				Provenance: catalog.Provenance{
					DerivationMode: protocol.DerivationAnySupport,
					Supports: []catalog.Support{{
						SupportID: "support-" + string(chunkID), Complete: true,
						Evidence: []catalog.EvidenceRef{{
							ResourceID: chunkID, Type: protocol.ResourceChunk,
							Versions: chunkMetadata.Versions, Document: documentRef,
						}},
					}},
				},
			}
			resources = append(resources, claimMetadata)
			set.Claims = append(set.Claims, protocol.Claim{
				ClaimID: string(claimID), Text: claimText, Confidence: "medium",
				EvidenceChunkIDs: []string{item.ChunkID},
			})

			// Emit deterministic cross-document Claim and Relation edges from
			// Markdown links, WikiLinks, and frontmatter typed relations.
			crossLinks := collectChunkCrossDocLinks(
				source.source.Path, parsedDoc.frontmatter, item.Text,
				knownSourcePaths, uniqueBasenames,
			)
			for _, link := range crossLinks {
				targetEntityID, ok := documentEntityIDs[link.targetPath]
				if !ok || targetEntityID == documentEntityID {
					continue
				}
				predKey, err := protocol.NewClaimPredicateKey(string(link.predicate))
				if err != nil {
					return repository.ArtifactSet{}, projectionBuild{}, err
				}
				linkClaimKey := fmt.Sprintf("%s#claim:%s:%s", chunkKey, link.predicate, link.targetPath)
				linkClaimID, err := protocol.NewStableResourceID(
					scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceClaim, linkClaimKey,
				)
				if err != nil {
					return repository.ArtifactSet{}, projectionBuild{}, err
				}
				linkClaimText := fmt.Sprintf("%s %s %s", doc.Path, link.predicate, link.targetPath)
				linkClaimMetadata, err := catalog.NewResourceMetadata(
					scope, protocol.ResourceClaim, linkClaimKey, "claim:"+string(linkClaimID), linkClaimID,
					protocol.NewContentDigest(linkClaimText), versions("content_"+fullHash([]byte(linkClaimText))[:24]),
					catalog.SensitivityInternal, localSecurityDomain,
				)
				if err != nil {
					return repository.ArtifactSet{}, projectionBuild{}, err
				}
				linkClaimMetadata.Dependencies = []protocol.ResourceID{
					documentID, chunkID, chunkEntityID, targetEntityID,
				}
				sort.Slice(linkClaimMetadata.Dependencies, func(i, j int) bool {
					return linkClaimMetadata.Dependencies[i] < linkClaimMetadata.Dependencies[j]
				})
				linkClaimMetadata.ClaimRecord = &catalog.ClaimProjectionRecord{
					BindingState:      catalog.ClaimBindingSourceBacked,
					SubjectResourceID: chunkEntityID,
					PredicateKey:      predKey,
					ObjectResourceID:  targetEntityID,
					SourceDocument:    documentRef,
					Provenance: catalog.Provenance{
						DerivationMode: protocol.DerivationAnySupport,
						Supports: []catalog.Support{{
							SupportID: "support-" + string(chunkID), Complete: true,
							Evidence: []catalog.EvidenceRef{{
								ResourceID: chunkID, Type: protocol.ResourceChunk,
								Versions: chunkMetadata.Versions, Document: documentRef,
							}},
						}},
					},
				}
				resources = append(resources, linkClaimMetadata)
				set.Claims = append(set.Claims, protocol.Claim{
					ClaimID: string(linkClaimID), Text: linkClaimText, Confidence: "high",
					EvidenceChunkIDs: []string{item.ChunkID},
				})
				set.Relations = append(set.Relations, protocol.Relation{
					RelationID:       string(linkClaimID),
					SubjectID:        string(chunkEntityID),
					Predicate:        string(link.predicate),
					ObjectID:         string(targetEntityID),
					EvidenceChunkIDs: []string{item.ChunkID},
				})
			}
		}
		sort.Strings(evidenceChunkIDs)
		sort.Slice(entityDependencies, func(i, j int) bool { return entityDependencies[i] < entityDependencies[j] })
		if len(entityDependencies) == 0 {
			entityDependencies = []protocol.ResourceID{documentID}
		}
		entityMetadata, err := catalog.NewResourceMetadata(
			scope, protocol.ResourceEntity, documentEntityKey, "entity:"+string(documentEntityID), documentEntityID,
			protocol.NewContentDigest(firstNonEmpty(doc.Title, doc.Path)), versions("content_"+fullHash([]byte(firstNonEmpty(doc.Title, doc.Path)))[:24]),
			catalog.SensitivityInternal, localSecurityDomain,
		)
		if err != nil {
			return repository.ArtifactSet{}, projectionBuild{}, err
		}
		entityMetadata.Dependencies = entityDependencies
		resources = append(resources, entityMetadata)
		set.Entities = append(set.Entities, protocol.Entity{
			EntityID: string(documentEntityID), Name: firstNonEmpty(doc.Title, doc.Path), Type: "Document",
			Aliases: []string{doc.Path}, EvidenceChunkIDs: evidenceChunkIDs,
		})
	}
	sort.Slice(artifactDependencyIDs, func(i, j int) bool { return artifactDependencyIDs[i] < artifactDependencyIDs[j] })
	artifactID, err := protocol.NewStableResourceID(scope.TenantID, scope.KnowledgeBaseID, protocol.ResourceDerivedArtifact, "artifacts/bundle")
	if err != nil {
		return repository.ArtifactSet{}, projectionBuild{}, err
	}
	summaryText := fmt.Sprintf("Built %d documents and %d chunks.", len(set.Documents), len(set.Chunks))
	summaryDigest := protocol.NewContentDigest(summaryText)
	artifactMetadata, err := catalog.NewResourceMetadata(
		scope, protocol.ResourceDerivedArtifact, "artifacts/bundle", "artifact:"+string(artifactID), artifactID,
		summaryDigest, versions("content_"+strings.TrimPrefix(string(summaryDigest), "sha256:")[:24]),
		catalog.SensitivityInternal, localSecurityDomain,
	)
	if err != nil {
		return repository.ArtifactSet{}, projectionBuild{}, err
	}
	artifactMetadata.Dependencies = artifactDependencyIDs
	artifactSecurity, err := protocol.NewDerivedArtifactSecurityRecord(
		string(protocol.DerivedArtifactSummary), "", derivedArtifactSecurityIdentity(artifactMetadata),
		[]protocol.DerivedArtifactSupportGroup{{
			SupportID: "support-all-documents", Resources: artifactSupportResources, Complete: true,
		}},
		localSecurityDomain,
		materializationAuthorization,
	)
	if err != nil {
		return repository.ArtifactSet{}, projectionBuild{}, fmt.Errorf("materialize derived artifact security: %w", err)
	}
	artifactMetadata.DerivedArtifactSecurity = &artifactSecurity
	resources = append(resources, artifactMetadata)
	sort.Slice(set.Relations, func(i, j int) bool { return set.Relations[i].RelationID < set.Relations[j].RelationID })
	sort.Slice(resources, func(i, j int) bool { return resources[i].ResourceID < resources[j].ResourceID })

	set.Summaries = []protocol.Summary{{
		SummaryID:        string(artifactID),
		Text:             summaryText,
		EvidenceChunkIDs: chunkIDs(set.Chunks),
	}}
	generatedAt := time.Unix(0, 0).UTC()
	set.Manifest = protocol.ArtifactManifest{
		Version: 1, Workspace: scope.KnowledgeBaseID, GeneratedAt: generatedAt,
		SourceCount: len(sources), DocumentCount: len(set.Documents), ChunkCount: len(set.Chunks),
		EntityCount: len(set.Entities), RelationCount: len(set.Relations), ClaimCount: len(set.Claims),
		SummaryCount: len(set.Summaries),
	}
	set.SchemaYAML = defaultSchemaYAML
	set.BuildReport = renderBuildReport(set.Manifest)
	publishedResources := make([]catalog.ResourceMetadata, len(resources))
	for i, resource := range resources {
		resource.ServingState = catalog.StatePublished
		resource.ProjectionStatus = catalog.SucceededProjectionStatus()
		publishedResources[i] = resource
	}
	publicProjection, err := catalog.NewProjection(scope, projectionVersion, snapshot.Ref(), catalog.StatePublished, publishedResources)
	if err != nil {
		return repository.ArtifactSet{}, projectionBuild{}, err
	}
	set.GraphBindings, set.ClaimBindings, err = catalog.ProjectionGraphBindings(publicProjection)
	if err != nil {
		return repository.ArtifactSet{}, projectionBuild{}, err
	}
	projectionJSON, err := json.MarshalIndent(publicProjection, "", "  ")
	if err != nil {
		return repository.ArtifactSet{}, projectionBuild{}, err
	}
	set.ProjectionJSON = append(projectionJSON, '\n')
	set.ProjectionResourceCount = len(publicProjection.Resources)

	var embStats embeddingBuildStats
	if s.embedder != nil {
		records, stats, err := s.populateBuildEmbeddings(ctx, embeddingModel, set)
		if err != nil {
			return repository.ArtifactSet{}, projectionBuild{}, fmt.Errorf("compute build embeddings: %w", err)
		}
		set.Embeddings = records
		embStats = stats
	}

	set.BundleManifest = protocol.ArtifactBundleManifest{
		Version: protocol.ArtifactBundleManifestVersion, ProjectionID: projectionVersion,
		ProjectionVersion: projectionVersion, Namespace: namespaceBase + "__" + projectionVersion,
		AuthorizationObject:         "knowledge-base:" + scope.KnowledgeBaseID,
		AuthorizationVersion:        aclVersion,
		GraphBindingContractVersion: protocol.GraphBindingContractVersion,
		SourceSnapshot: protocol.ArtifactSourceSnapshot{
			Version: snapshot.Ref().Version, Digest: strings.TrimPrefix(string(snapshot.Ref().Digest), "sha256:"),
			DocumentCount: snapshot.Ref().DocumentCount,
		},
		GeneratedAt: generatedAt, Compatibility: set.Manifest,
	}
	payloads, err := repository.CanonicalArtifactFiles(set)
	if err != nil {
		return repository.ArtifactSet{}, projectionBuild{}, err
	}
	set.BundleManifest.Files = repository.ArtifactFileDescriptors(payloads)
	if err := set.BundleManifest.Validate(); err != nil {
		return repository.ArtifactSet{}, projectionBuild{}, err
	}

	current, publicationBase, err := s.selectedBaseProjectionForPublication(ctx, scope)
	if err != nil {
		return repository.ArtifactSet{}, projectionBuild{}, err
	}
	return set, projectionBuild{
		base:             current,
		publicationBase:  publicationBase,
		nonBlankDocCount: nonBlankDocCount,
		embeddings:       embStats,
		noop:             current.Version == projectionVersion,
	}, nil
}

func derivedArtifactSecurityIdentity(metadata catalog.ResourceMetadata) protocol.DerivedArtifactResourceIdentity {
	return protocol.DerivedArtifactResourceIdentity{
		ResourceID: metadata.ResourceID, Type: metadata.Type,
		AuthorizationID: metadata.AuthorizationObject, AuthorizationResourceID: metadata.AuthorizationResourceID,
		ContentDigest: metadata.ContentDigest, Versions: metadata.Versions,
	}
}

func derivedArtifactMaterializationAuthorization(
	ctx context.Context,
	scope catalog.Scope,
	aclVersion string,
) (protocol.AuthorizationContext, bool, error) {
	if authorization, ok := protocol.AuthorizationContextFrom(ctx); ok {
		if err := authorization.Validate(); err != nil {
			return protocol.AuthorizationContext{}, false, fmt.Errorf("materialize derived artifact security: %w", err)
		}
		if authorization.TenantID != scope.TenantID ||
			authorization.KnowledgeBaseID != scope.KnowledgeBaseID ||
			authorization.ACLWatermark != aclVersion {
			return protocol.AuthorizationContext{}, false, fmt.Errorf(
				"materialize derived artifact security: authorization context does not match projection scope",
			)
		}
		return authorization, true, nil
	}
	return protocol.AuthorizationContext{
		Version:  protocol.SecurityContractVersion,
		TenantID: scope.TenantID, KnowledgeBaseID: scope.KnowledgeBaseID,
		PrincipalID: "local", SessionID: "materialize", RequestID: "artifacts-bundle",
		AuthorizationModelID: "local-model-v1", IdentityWatermark: "local-identity-v1",
		ACLWatermark: aclVersion, Consistency: protocol.ConsistencyHigherConsistency,
	}, false, nil
}

func permissionedDerivedBuildConfigVersion(
	buildConfigVersion string,
	authorization protocol.AuthorizationContext,
) string {
	bindings := []string{
		buildConfigVersion,
		authorization.Version,
		authorization.TenantID,
		authorization.KnowledgeBaseID,
		authorization.PrincipalID,
		authorization.AgentID,
		authorization.TaskID,
		string(authorization.Consistency),
		authorization.AuthorizationModelID,
		authorization.IdentityWatermark,
		authorization.ACLWatermark,
	}
	return "build_" + fullHash([]byte(strings.Join(bindings, "\x00")))[:24]
}

func (s service) selectedBaseProjection(ctx context.Context, scope catalog.Scope) (catalog.Projection, error) {
	projection, _, err := s.selectedBaseProjectionForPublication(ctx, scope)
	return projection, err
}

func (s service) selectedBaseProjectionForPublication(
	ctx context.Context,
	scope catalog.Scope,
) (catalog.Projection, repository.ArtifactPublicationBase, error) {
	data, err := s.repo.ReadCurrentProjection(ctx)
	if err == nil {
		var projection catalog.Projection
		if err := json.Unmarshal(data, &projection); err != nil {
			return catalog.Projection{}, repository.ArtifactPublicationBase{}, fmt.Errorf("decode selected artifact projection: %w", err)
		}
		if err := projection.Validate(); err != nil {
			return catalog.Projection{}, repository.ArtifactPublicationBase{}, fmt.Errorf("validate selected artifact projection: %w", err)
		}
		publicationBase := repository.ArtifactPublicationBase{ProjectionVersion: projection.Version}
		if projection.Scope == scope {
			return projection, publicationBase, nil
		}
		empty, emptyErr := emptyBaseProjection(scope)
		return empty, publicationBase, emptyErr
	} else if !errors.Is(err, repository.ErrArtifactCurrentNotFound) {
		return catalog.Projection{}, repository.ArtifactPublicationBase{}, err
	}
	empty, err := emptyBaseProjection(scope)
	return empty, repository.ArtifactPublicationBase{Absent: true}, err
}

func emptyBaseProjection(scope catalog.Scope) (catalog.Projection, error) {
	emptySnapshot, err := catalog.NewSourceSnapshot(scope, "workspace", "source-empty", localSecurityDomain, nil)
	if err != nil {
		return catalog.Projection{}, err
	}
	emptyVersion := "projection-empty-" + fullHash([]byte(scope.TenantID + "\x00" + scope.KnowledgeBaseID))[:24]
	return catalog.NewProjection(scope, emptyVersion, emptySnapshot.Ref(), catalog.StatePublished, nil)
}

func sourceSnapshotVersion(scope catalog.Scope, sources []loadedSource) (string, error) {
	payload := struct {
		Scope          catalog.Scope `json:"scope"`
		SecurityDomain string        `json:"security_domain"`
		Sources        []struct {
			Path   string                 `json:"path"`
			Digest protocol.ContentDigest `json:"digest"`
		} `json:"sources"`
	}{Scope: scope, SecurityDomain: localSecurityDomain}
	for _, source := range sources {
		payload.Sources = append(payload.Sources, struct {
			Path   string                 `json:"path"`
			Digest protocol.ContentDigest `json:"digest"`
		}{Path: source.source.Path, Digest: source.digest})
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return "source-" + fullHash(data)[:24], nil
}

func canonicalProjectionVersion(
	scope catalog.Scope,
	snapshot catalog.SourceSnapshotRef,
	aclVersion string,
	buildConfigVersion string,
	graphBindingContractVersion int,
) (string, error) {
	return canonicalProjectionVersionForSchema(
		projectionSchema, scope, snapshot, aclVersion, buildConfigVersion, graphBindingContractVersion,
	)
}

func canonicalProjectionVersionForSchema(
	schema string,
	scope catalog.Scope,
	snapshot catalog.SourceSnapshotRef,
	aclVersion string,
	buildConfigVersion string,
	graphBindingContractVersion int,
) (string, error) {
	payload := struct {
		Schema                      string                    `json:"schema"`
		Scope                       catalog.Scope             `json:"scope"`
		Snapshot                    catalog.SourceSnapshotRef `json:"source_snapshot"`
		ACL                         string                    `json:"acl_version"`
		BuildConfig                 string                    `json:"build_config_version"`
		Index                       string                    `json:"index_version"`
		Graph                       string                    `json:"graph_version"`
		GraphBindingContractVersion int                       `json:"graph_binding_contract_version,omitempty"`
	}{
		Schema: schema, Scope: scope, Snapshot: snapshot, ACL: aclVersion,
		BuildConfig: buildConfigVersion, Index: "index-v1", Graph: "graph-v1",
		GraphBindingContractVersion: graphBindingContractVersion,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return "prj_" + fullHash(data)[:32], nil
}

func nativeBuildConfigVersion(namespace string, embeddingModel string) (string, error) {
	payload := struct {
		Schema         string `json:"schema"`
		Namespace      string `json:"namespace"`
		EmbeddingModel string `json:"embedding_model,omitempty"`
	}{
		Schema:         "native-build-config-v2",
		Namespace:      namespace,
		EmbeddingModel: embeddingModel,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return "build_" + fullHash(encoded)[:24], nil
}

func (s service) populateBuildEmbeddings(
	ctx context.Context,
	model string,
	set repository.ArtifactSet,
) ([]protocol.EmbeddingRecord, embeddingBuildStats, error) {
	textsByDigest := collectArtifactTextsByDigest(set)
	if len(textsByDigest) == 0 {
		return nil, embeddingBuildStats{Model: model}, nil
	}

	digests := make([]protocol.ContentDigest, 0, len(textsByDigest))
	for digest := range textsByDigest {
		digests = append(digests, digest)
	}
	sort.Slice(digests, func(i, j int) bool { return digests[i] < digests[j] })

	reusable := s.loadReusableEmbeddings(ctx, model)
	missingDigests := make([]protocol.ContentDigest, 0)
	missingTexts := make([]string, 0)
	records := make([]protocol.EmbeddingRecord, 0, len(digests))
	reusedCount := 0

	for _, digest := range digests {
		if existing, ok := reusable[digest]; ok {
			records = append(records, existing)
			reusedCount++
			continue
		}
		missingDigests = append(missingDigests, digest)
		missingTexts = append(missingTexts, textsByDigest[digest])
	}

	computedCount := 0
	if len(missingTexts) > 0 {
		vectors, err := s.embedder.Embed(ctx, missingTexts)
		if err != nil {
			return nil, embeddingBuildStats{}, err
		}
		if len(vectors) != len(missingTexts) {
			return nil, embeddingBuildStats{}, fmt.Errorf("embedder returned %d vectors for %d texts", len(vectors), len(missingTexts))
		}
		for i, digest := range missingDigests {
			unit, err := protocol.NormalizeEmbeddingVector(vectors[i])
			if err != nil {
				return nil, embeddingBuildStats{}, fmt.Errorf("normalize vector %d: %w", i, err)
			}
			records = append(records, protocol.EmbeddingRecord{
				ContentDigest: digest,
				Model:         model,
				Dimensions:    len(unit),
				Vector:        unit,
			})
			computedCount++
		}
	}

	protocol.SortEmbeddingRecords(records)
	if err := protocol.ValidateEmbeddingRecords(records); err != nil {
		return nil, embeddingBuildStats{}, err
	}
	return records, embeddingBuildStats{
		Model:    model,
		Count:    len(records),
		Reused:   reusedCount,
		Computed: computedCount,
	}, nil
}

func collectArtifactTextsByDigest(set repository.ArtifactSet) map[protocol.ContentDigest]string {
	texts := make(map[protocol.ContentDigest]string)
	add := func(text string) {
		if text == "" {
			return
		}
		digest := protocol.NewContentDigest(text)
		if _, exists := texts[digest]; !exists {
			texts[digest] = text
		}
	}
	for _, doc := range set.Documents {
		title := strings.TrimSpace(doc.Title)
		if title == "" {
			title = doc.Path
		}
		add(title)
	}
	for _, chunk := range set.Chunks {
		add(chunk.Text)
	}
	for _, entity := range set.Entities {
		add(entity.Name)
	}
	for _, claim := range set.Claims {
		add(claim.Text)
	}
	for _, summary := range set.Summaries {
		add(summary.Text)
	}
	return texts
}

func (s service) loadReusableEmbeddings(ctx context.Context, model string) map[protocol.ContentDigest]protocol.EmbeddingRecord {
	reader, ok := s.repo.(repository.SelectedArtifactReader)
	if !ok {
		return nil
	}
	bundle, err := reader.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		return nil
	}
	raw, ok := bundle.Files[protocol.EmbeddingsArtifactPath]
	if !ok || len(raw) == 0 {
		return nil
	}
	records, err := decodeEmbeddingJSONL(raw)
	if err != nil || len(records) == 0 {
		return nil
	}
	if err := protocol.ValidateEmbeddingRecords(records); err != nil {
		return nil
	}
	if records[0].Model != model {
		return nil
	}
	reusable := make(map[protocol.ContentDigest]protocol.EmbeddingRecord, len(records))
	for _, record := range records {
		reusable[record.ContentDigest] = record
	}
	return reusable
}

func decodeEmbeddingJSONL(raw []byte) ([]protocol.EmbeddingRecord, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var out []protocol.EmbeddingRecord
	for {
		var record protocol.EmbeddingRecord
		err := dec.Decode(&record)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		out = append(out, record)
	}
}

type reusableDocChunks struct {
	digest protocol.ContentDigest
	chunks []chunk
}

func (s service) loadReusableDocumentChunks(ctx context.Context, scope catalog.Scope) map[string]reusableDocChunks {
	reader, ok := s.repo.(repository.SelectedArtifactReader)
	if !ok {
		return nil
	}
	bundle, err := reader.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		return nil
	}
	projRaw, ok := bundle.Files["projection.json"]
	if !ok || len(projRaw) == 0 {
		return nil
	}
	chunksRaw, ok := bundle.Files["chunks.jsonl"]
	if !ok || len(chunksRaw) == 0 {
		return nil
	}
	var prevProj catalog.Projection
	if err := json.Unmarshal(projRaw, &prevProj); err != nil {
		return nil
	}
	if prevProj.Scope != scope || prevProj.Validate() != nil {
		return nil
	}
	type docInfo struct {
		sourceKey string
		digest    protocol.ContentDigest
	}
	docByID := make(map[string]docInfo)
	for _, r := range prevProj.Resources {
		if r.Type == protocol.ResourceDocument && r.IsServing() && r.SourceKey != "" && r.ContentDigest != "" {
			docByID[string(r.ResourceID)] = docInfo{
				sourceKey: r.SourceKey,
				digest:    r.ContentDigest,
			}
		}
	}
	if len(docByID) == 0 {
		return nil
	}
	byDocID := make(map[string][]chunk, len(docByID))
	dec := json.NewDecoder(bytes.NewReader(chunksRaw))
	for {
		var item protocol.Chunk
		err := dec.Decode(&item)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil
		}
		if _, known := docByID[item.DocumentID]; !known {
			continue
		}
		if item.Span[0] < 0 || item.Span[1] <= item.Span[0] || item.Span[1]-item.Span[0] != len(item.Text) {
			return nil
		}
		if item.LineSpan[0] < 1 || item.LineSpan[1] < item.LineSpan[0] {
			return nil
		}
		byDocID[item.DocumentID] = append(byDocID[item.DocumentID], chunk{
			span:        item.Span,
			lineSpan:    item.LineSpan,
			headingPath: item.HeadingPath,
			text:        item.Text,
		})
	}
	out := make(map[string]reusableDocChunks, len(byDocID))
	for docID, items := range byDocID {
		if len(items) == 0 {
			continue
		}
		sort.Slice(items, func(i, j int) bool { return items[i].span[0] < items[j].span[0] })
		valid := true
		prevEnd := 0
		for _, item := range items {
			if item.span[0] < prevEnd {
				valid = false
				break
			}
			prevEnd = item.span[1]
		}
		if !valid {
			continue
		}
		info := docByID[docID]
		out[info.sourceKey] = reusableDocChunks{
			digest: info.digest,
			chunks: items,
		}
	}
	return out
}

func canonicalACLVersion(scope catalog.Scope) string {
	payload := strings.Join([]string{
		projectionSchema,
		scope.TenantID,
		scope.KnowledgeBaseID,
		localSecurityDomain,
		"document-boundary-v1",
	}, "\x00")
	return "acl_" + fullHash([]byte(payload))[:24]
}

// ResolveMaterializationAuthorizationScope returns the exact scope the build
// planner derives from the effective workspace configuration. Permissioned
// callers use this rather than reconstructing security identifiers separately.
func ResolveMaterializationAuthorizationScope(
	_ string,
	cfg repository.Config,
) (MaterializationAuthorizationScope, error) {
	namespace := firstNonEmpty(cfg.Knowledge.Namespace, defaultKnowledgeNamespace)
	scope := catalog.Scope{TenantID: localTenantID, KnowledgeBaseID: canonicalNamespace(namespace)}
	return MaterializationAuthorizationScope{
		TenantID: scope.TenantID, KnowledgeBaseID: scope.KnowledgeBaseID,
		ACLWatermark: canonicalACLVersion(scope),
	}, nil
}

func (s service) executeProjectionBuild(ctx context.Context, artifacts repository.ArtifactSet, build projectionBuild) (map[string]any, error) {
	if err := s.verifySelectedBaseProjection(ctx, build.base); err != nil {
		return nil, err
	}
	buildData := nativeBuildMetadata(artifacts, build.nonBlankDocCount, build.embeddings)
	if err := s.repo.StageArtifacts(ctx, artifacts); err != nil {
		return nil, err
	}
	if err := s.verifySelectedBaseProjection(ctx, build.base); err != nil {
		return nil, err
	}
	if err := s.repo.PublishArtifacts(ctx, build.publicationBase, artifacts.BundleManifest); err != nil {
		return nil, fmt.Errorf("publish artifact serving pointer: %w", err)
	}
	if build.noop {
		buildData["projection_version"] = artifacts.BundleManifest.ProjectionVersion
		buildData["idempotent_noop"] = true
	}
	return buildData, nil
}

func nativeBuildMetadata(artifacts repository.ArtifactSet, docCount int, emb embeddingBuildStats) map[string]any {
	meta := map[string]any{
		"mode":      string(ModeNative),
		"namespace": artifacts.BundleManifest.Namespace,
		"documents": docCount,
	}
	if emb.Model != "" {
		meta["embedding_model"] = emb.Model
		meta["embedding_count"] = emb.Count
		meta["embedding_reused"] = emb.Reused
		meta["embedding_computed"] = emb.Computed
	}
	return meta
}

func (s service) verifySelectedBaseProjection(ctx context.Context, expected catalog.Projection) error {
	selected, err := s.selectedBaseProjection(ctx, expected.Scope)
	if err != nil {
		return err
	}
	if selected.Scope != expected.Scope || selected.Version != expected.Version {
		return fmt.Errorf(
			"public projection base changed from %s to %s: %w",
			expected.Version, selected.Version, repository.ErrArtifactPublicationStaleBase,
		)
	}
	return nil
}
