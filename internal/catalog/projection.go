package catalog

import (
	"fmt"
	"sort"

	"github.com/zzqDeco/knote/internal/protocol"
)

type Projection struct {
	Scope          Scope              `json:"scope"`
	Version        string             `json:"version"`
	SourceSnapshot SourceSnapshotRef  `json:"source_snapshot"`
	State          LifecycleState     `json:"state"`
	Resources      []ResourceMetadata `json:"resources"`
}

func NewProjection(
	scope Scope,
	version string,
	snapshot SourceSnapshotRef,
	state LifecycleState,
	resources []ResourceMetadata,
) (Projection, error) {
	projection := Projection{
		Scope: scope, Version: version, SourceSnapshot: snapshot, State: state,
		Resources: append([]ResourceMetadata(nil), resources...),
	}
	projection.normalize()
	if err := projection.Validate(); err != nil {
		return Projection{}, err
	}
	return projection, nil
}

func (p Projection) Validate() error {
	if err := p.Scope.Validate(); err != nil {
		return err
	}
	if err := validateToken("projection version", p.Version); err != nil {
		return err
	}
	if err := p.SourceSnapshot.Validate(); err != nil {
		return err
	}
	if p.SourceSnapshot.Scope != p.Scope {
		return fmt.Errorf("projection source snapshot crosses its scope")
	}
	if err := p.State.Validate(); err != nil {
		return err
	}
	resourcesByID := make(map[protocol.ResourceID]ResourceMetadata, len(p.Resources))
	snapshotDocumentCount := 0
	for i, resource := range p.Resources {
		if err := resource.Validate(); err != nil {
			return fmt.Errorf("resource %s: %w", resource.ResourceID, err)
		}
		if resource.Scope != p.Scope || resource.Versions.Projection != p.Version {
			return fmt.Errorf("resource %s crosses the projection scope or version", resource.ResourceID)
		}
		if resource.Versions.Source != p.SourceSnapshot.Version {
			return fmt.Errorf("resource %s crosses the projection source version", resource.ResourceID)
		}
		if resource.SecurityDomain != p.SourceSnapshot.SecurityDomain {
			return fmt.Errorf("resource %s crosses the projection security domain", resource.ResourceID)
		}
		if _, ok := resourcesByID[resource.ResourceID]; ok {
			return fmt.Errorf("duplicate resource_id %s", resource.ResourceID)
		}
		resourcesByID[resource.ResourceID] = resource
		if i > 0 && p.Resources[i-1].ResourceID > resource.ResourceID {
			return fmt.Errorf("projection resources are not in canonical order")
		}
		if p.State == StatePublished && !resource.ServingState.IsTerminal() && !resource.IsServing() &&
			!isQuarantinedLegacyDerivedArtifact(resource) {
			return fmt.Errorf("published projection contains non-serving resource %s", resource.ResourceID)
		}
		if p.State != StatePublished && resource.IsServing() {
			return fmt.Errorf("non-published projection contains serving resource %s", resource.ResourceID)
		}
		if p.State == StatePublished && resource.Type == protocol.ResourceDocument &&
			(resource.IsServing() || resource.ServingState == StateRevoked) {
			snapshotDocumentCount++
		}
	}
	if p.State == StatePublished && snapshotDocumentCount != p.SourceSnapshot.DocumentCount {
		return fmt.Errorf(
			"projection document count %d does not match source snapshot document count %d",
			snapshotDocumentCount, p.SourceSnapshot.DocumentCount,
		)
	}
	for _, resource := range p.Resources {
		if resource.Type == protocol.ResourceClaim && resource.ClaimRecord != nil {
			if err := validateProjectionClaimRecord(resource, *resource.ClaimRecord, resourcesByID); err != nil {
				return err
			}
		}
		if resource.Type == protocol.ResourceDerivedArtifact && resource.DerivedArtifactSecurity != nil {
			if err := validateProjectionDerivedArtifactSecurity(resource, resourcesByID); err != nil {
				return err
			}
		}
	}
	for _, resource := range p.Resources {
		if resource.IsServing() && resource.Type != protocol.ResourceDocument &&
			resource.Type != protocol.ResourceChunk && len(resource.Dependencies) == 0 {
			return fmt.Errorf("serving resource %s has no canonical dependencies", resource.ResourceID)
		}
		for _, dependency := range resource.Dependencies {
			dependencyResource, ok := resourcesByID[dependency]
			if !ok {
				return fmt.Errorf("resource %s dependency %s is not in the projection", resource.ResourceID, dependency)
			}
			if resource.IsServing() && resource.Type != protocol.ResourceDerivedArtifact && !dependencyResource.IsServing() {
				return fmt.Errorf("serving resource %s depends on non-serving resource %s", resource.ResourceID, dependency)
			}
		}
		if resource.Type != protocol.ResourceChunk || !resource.IsServing() {
			continue
		}
		document, ok := resourcesByID[resource.AuthorizationResourceID]
		if !ok || document.Type != protocol.ResourceDocument || !document.IsServing() {
			return fmt.Errorf("serving chunk %s has no serving parent document", resource.ResourceID)
		}
		if !chunkInheritsDocumentAuthorization(resource, document) {
			return fmt.Errorf("serving chunk %s does not inherit its parent document authorization boundary", resource.ResourceID)
		}
	}
	return nil
}

func isQuarantinedLegacyDerivedArtifact(resource ResourceMetadata) bool {
	return resource.Type == protocol.ResourceDerivedArtifact && resource.DerivedArtifactSecurity == nil &&
		resource.ServingState == StatePublished && resource.ProjectionStatus.Ready()
}

func validateProjectionDerivedArtifactSecurity(
	artifact ResourceMetadata,
	resources map[protocol.ResourceID]ResourceMetadata,
) error {
	record := artifact.DerivedArtifactSecurity
	if record == nil {
		return nil
	}
	dependencies := make([]protocol.ResourceID, 0)
	completeServingGroups := 0
	for _, support := range record.Supports {
		groupServing := record.DerivationMode == protocol.DerivationAllRequired || support.Complete
		for _, identity := range support.Resources {
			resource, ok := resources[identity.ResourceID]
			if !ok || derivedArtifactResourceIdentity(resource) != identity {
				return fmt.Errorf("derived artifact %s support %s does not resolve exactly", artifact.ResourceID, support.SupportID)
			}
			dependencies = append(dependencies, identity.ResourceID)
			groupServing = groupServing && resource.IsServing()
		}
		if groupServing {
			completeServingGroups++
		}
	}
	if !resourceIDsEqual(artifact.Dependencies, canonicalResourceIDs(dependencies)) {
		return fmt.Errorf("derived artifact %s dependencies do not match its support groups", artifact.ResourceID)
	}
	if !artifact.IsServing() {
		return nil
	}
	switch record.DerivationMode {
	case protocol.DerivationAllRequired:
		if completeServingGroups != len(record.Supports) {
			return fmt.Errorf("serving derived artifact %s has an unavailable required support group", artifact.ResourceID)
		}
	case protocol.DerivationAnySupport:
		if completeServingGroups == 0 {
			return fmt.Errorf("serving derived artifact %s has no complete serving support group", artifact.ResourceID)
		}
	default:
		return fmt.Errorf("serving derived artifact %s has an invalid derivation mode", artifact.ResourceID)
	}
	return nil
}

func validateProjectionClaimRecord(
	claim ResourceMetadata,
	record ClaimProjectionRecord,
	resources map[protocol.ResourceID]ResourceMetadata,
) error {
	source, ok := resources[record.SourceDocument.ResourceID]
	if !ok || source.Type != protocol.ResourceDocument ||
		source.Versions.Source != record.SourceDocument.SourceVersion ||
		source.Versions.Content != record.SourceDocument.ContentVersion ||
		source.Versions.ACL != record.SourceDocument.ACLVersion ||
		source.Versions.Projection != record.SourceDocument.ProjectionVersion {
		return fmt.Errorf("claim %s: %w", claim.ResourceID, ErrInvalidClaimRecord)
	}
	dependencies := []protocol.ResourceID{record.SourceDocument.ResourceID}
	for _, support := range record.Provenance.Supports {
		for _, evidence := range support.Evidence {
			resource, exists := resources[evidence.ResourceID]
			if !exists || resource.Type != evidence.Type || resource.Versions != evidence.Versions {
				return fmt.Errorf("claim %s: %w", claim.ResourceID, ErrInvalidClaimRecord)
			}
			if evidence.Document != record.SourceDocument {
				return fmt.Errorf("claim %s: %w", claim.ResourceID, ErrInvalidClaimRecord)
			}
			if resource.Type == protocol.ResourceDocument && resource.ResourceID != source.ResourceID {
				return fmt.Errorf("claim %s: %w", claim.ResourceID, ErrInvalidClaimRecord)
			}
			if resource.Type == protocol.ResourceChunk && resource.AuthorizationResourceID != source.ResourceID {
				return fmt.Errorf("claim %s: %w", claim.ResourceID, ErrInvalidClaimRecord)
			}
			dependencies = append(dependencies, evidence.ResourceID)
		}
	}
	if record.IsSourceBacked() {
		for _, endpoint := range []protocol.ResourceID{record.SubjectResourceID, record.ObjectResourceID} {
			resource, exists := resources[endpoint]
			if !exists || resource.Type != protocol.ResourceEntity {
				return fmt.Errorf("claim %s: %w", claim.ResourceID, ErrInvalidClaimRecord)
			}
			dependencies = append(dependencies, endpoint)
		}
	}
	if !resourceIDsEqual(claim.Dependencies, canonicalResourceIDs(dependencies)) {
		return fmt.Errorf("claim %s: %w", claim.ResourceID, ErrInvalidClaimRecord)
	}
	return nil
}

func (p Projection) IsServing(resourceID protocol.ResourceID) bool {
	if p.State != StatePublished {
		return false
	}
	index := sort.Search(len(p.Resources), func(i int) bool { return p.Resources[i].ResourceID >= resourceID })
	return index < len(p.Resources) && p.Resources[index].ResourceID == resourceID && p.Resources[index].IsServing()
}

func (p *Projection) normalize() {
	sort.Slice(p.Resources, func(i, j int) bool { return p.Resources[i].ResourceID < p.Resources[j].ResourceID })
}

func chunkInheritsDocumentAuthorization(chunk, document ResourceMetadata) bool {
	return document.AuthorizationObject == chunk.AuthorizationObject &&
		document.Versions.Source == chunk.Versions.Source &&
		document.Versions.ACL == chunk.Versions.ACL &&
		document.Versions.Projection == chunk.Versions.Projection
}
