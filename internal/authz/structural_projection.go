package authz

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/zzqDeco/knote/internal/catalog"
	"github.com/zzqDeco/knote/internal/protocol"
)

// StructuralTupleProjection is the complete body-free structural ReBAC tuple
// snapshot derived from a published Catalog projection. It manages structural
// ownership and inheritance edges only (organization, parent, source_document,
// subject, object) and never emits or overwrites human/IdP ACL grants.
type StructuralTupleProjection struct {
	ProjectionVersion   string  `json:"projection_version"`
	OrganizationObject  string  `json:"organization_object"`
	KnowledgeBaseObject string  `json:"knowledge_base_object"`
	Tuples              []Tuple `json:"tuples"`
}

// Validate checks canonical ordering, structural-only relations, and tuple invariants.
func (p StructuralTupleProjection) Validate() error {
	if err := validateToken("projection_version", p.ProjectionVersion); err != nil {
		return err
	}
	orgRef, err := parseReference("organization_object", p.OrganizationObject, false)
	if err != nil {
		return err
	}
	if !isDirectType(orgRef, TypeOrganization) {
		return fmt.Errorf("%w: organization_object must be %s:<id>", ErrInvalidRequest, TypeOrganization)
	}
	kbRef, err := parseReference("knowledge_base_object", p.KnowledgeBaseObject, false)
	if err != nil {
		return err
	}
	if !isDirectType(kbRef, TypeKnowledgeBase) {
		return fmt.Errorf("%w: knowledge_base_object must be %s:<id>", ErrInvalidRequest, TypeKnowledgeBase)
	}
	seen := make(map[Tuple]struct{}, len(p.Tuples))
	folderObjects := make(map[string]struct{})
	folderHasOrg := make(map[string]bool)
	parentOf := make(map[string]string)
	for index, tuple := range p.Tuples {
		if err := tuple.Validate(); err != nil {
			return fmt.Errorf("structural tuple %d: %w", index, err)
		}
		if !isStructuralRelation(tuple.Relation) {
			return fmt.Errorf("%w: non-structural relation %q is forbidden in structural projection", ErrInvalidRequest, tuple.Relation)
		}
		objRef, err := parseReference("tuple object", tuple.Object, false)
		if err != nil {
			return fmt.Errorf("structural tuple %d: %w", index, err)
		}
		_, objIsFolder := IsFolderType(objRef.typeName)
		if objIsFolder {
			folderObjects[tuple.Object] = struct{}{}
		}
		if tuple.Relation == RelationOrganization {
			if tuple.User != p.OrganizationObject {
				return fmt.Errorf("%w: structural organization tuple must target %q", ErrInvalidRequest, p.OrganizationObject)
			}
			if objIsFolder {
				folderHasOrg[tuple.Object] = true
			}
		}
		if tuple.Relation == RelationParent {
			userRef, err := parseReference("tuple user", tuple.User, false)
			if err != nil {
				return fmt.Errorf("structural tuple %d: %w", index, err)
			}
			if tuple.User != p.KnowledgeBaseObject {
				if _, userIsFolder := IsFolderType(userRef.typeName); !userIsFolder {
					return fmt.Errorf("%w: structural parent tuple must target %q or a %s object", ErrInvalidRequest, p.KnowledgeBaseObject, TypeFolder)
				}
				folderObjects[tuple.User] = struct{}{}
			}
			if existing, dup := parentOf[tuple.Object]; dup && existing != tuple.User {
				return fmt.Errorf("%w: structural object %q has multiple parent bindings", ErrInvalidRequest, tuple.Object)
			}
			parentOf[tuple.Object] = tuple.User
		}
		if index > 0 && tupleLess(tuple, p.Tuples[index-1]) {
			return fmt.Errorf("%w: structural tuples are not in canonical order", ErrInvalidRequest)
		}
		if _, duplicate := seen[tuple]; duplicate {
			return fmt.Errorf("%w: duplicate structural tuple", ErrInvalidRequest)
		}
		seen[tuple] = struct{}{}
	}
	for folderObj := range folderObjects {
		if !folderHasOrg[folderObj] {
			return fmt.Errorf("%w: structural folder %q is missing organization binding", ErrInvalidRequest, folderObj)
		}
		if _, ok := parentOf[folderObj]; !ok {
			return fmt.Errorf("%w: structural folder %q is missing parent binding", ErrInvalidRequest, folderObj)
		}
	}
	for child := range parentOf {
		visited := make(map[string]struct{})
		cur := child
		for cur != p.KnowledgeBaseObject {
			if _, loop := visited[cur]; loop {
				return fmt.Errorf("%w: structural parent cycle detected at %q", ErrInvalidRequest, cur)
			}
			visited[cur] = struct{}{}
			next, ok := parentOf[cur]
			if !ok {
				return fmt.Errorf("%w: structural parent chain from %q does not reach %q", ErrInvalidRequest, child, p.KnowledgeBaseObject)
			}
			cur = next
		}
	}
	return ValidateTuples(p.Tuples)
}

// ProjectCatalogStructuralTuples derives the complete structural OpenFGA tuple
// snapshot (knowledge_base, document, entity, and source-backed claim edges)
// from a selected, published Catalog projection.
func ProjectCatalogStructuralTuples(
	projection catalog.Projection,
	organizationID string,
) (StructuralTupleProjection, error) {
	if err := projection.Validate(); err != nil {
		return StructuralTupleProjection{}, err
	}
	if projection.State != catalog.StatePublished {
		return StructuralTupleProjection{}, fmt.Errorf("%w: structural tuple projection requires a published Catalog", ErrInvalidRequest)
	}
	if err := validateToken("organization_id", organizationID); err != nil {
		return StructuralTupleProjection{}, err
	}
	orgObject := TypeOrganization + ":" + organizationID
	if err := validateObject("organization_object", orgObject); err != nil {
		return StructuralTupleProjection{}, err
	}
	kbObject := TypeKnowledgeBase + ":" + projection.Scope.KnowledgeBaseID
	if err := validateObject("knowledge_base_object", kbObject); err != nil {
		return StructuralTupleProjection{}, err
	}

	resourcesByID := make(map[protocol.ResourceID]catalog.ResourceMetadata, len(projection.Resources))
	resourcesByAuthorizationObject := make(map[string]protocol.ResourceID, len(projection.Resources))
	for _, resource := range projection.Resources {
		resourcesByID[resource.ResourceID] = resource
		if !resource.IsServing() {
			continue
		}
		authorizationBoundary := resource.AuthorizationResourceID
		if existing, ok := resourcesByAuthorizationObject[resource.AuthorizationObject]; ok && existing != authorizationBoundary {
			return StructuralTupleProjection{}, fmt.Errorf(
				"%w: authorization object maps to multiple serving Catalog resources",
				ErrInvalidRequest,
			)
		}
		resourcesByAuthorizationObject[resource.AuthorizationObject] = authorizationBoundary
	}

	tupleSet := make(map[Tuple]struct{})
	addTuple := func(t Tuple) {
		tupleSet[t] = struct{}{}
	}
	addTuple(Tuple{User: orgObject, Relation: RelationOrganization, Object: kbObject})

	for _, resource := range projection.Resources {
		if !resource.IsServing() {
			continue
		}
		switch resource.Type {
		case protocol.ResourceDocument:
			if err := requireAuthorizationObjectType(resource, TypeDocument); err != nil {
				return StructuralTupleProjection{}, err
			}
			addTuple(Tuple{User: orgObject, Relation: RelationOrganization, Object: resource.AuthorizationObject})
			parentObj := kbObject
			for _, relFolder := range documentFolderChain(resource.SourceKey) {
				folderObj, err := CanonicalFolderObject(projection.Scope.KnowledgeBaseID, relFolder)
				if err != nil {
					return StructuralTupleProjection{}, fmt.Errorf("document %s folder %q: %w", resource.ResourceID, relFolder, err)
				}
				addTuple(Tuple{User: orgObject, Relation: RelationOrganization, Object: folderObj})
				addTuple(Tuple{User: parentObj, Relation: RelationParent, Object: folderObj})
				parentObj = folderObj
			}
			addTuple(Tuple{User: parentObj, Relation: RelationParent, Object: resource.AuthorizationObject})

		case protocol.ResourceEntity:
			if err := requireAuthorizationObjectType(resource, TypeEntity); err != nil {
				return StructuralTupleProjection{}, err
			}
			addTuple(Tuple{User: orgObject, Relation: RelationOrganization, Object: resource.AuthorizationObject})
			for _, depID := range resource.Dependencies {
				doc, err := resolveEntitySourceDocument(resourcesByID, depID)
				if err != nil {
					return StructuralTupleProjection{}, fmt.Errorf("entity %s source_document: %w", resource.ResourceID, err)
				}
				addTuple(Tuple{User: doc.AuthorizationObject, Relation: RelationSourceDocument, Object: resource.AuthorizationObject})
			}

		case protocol.ResourceClaim:
			if resource.ClaimRecord == nil || !resource.ClaimRecord.IsSourceBacked() {
				continue
			}
			if err := requireAuthorizationObjectType(resource, TypeClaim); err != nil {
				return StructuralTupleProjection{}, err
			}
			record := resource.ClaimRecord
			source, err := servingAuthorizationResource(resourcesByID, record.SourceDocument.ResourceID, protocol.ResourceDocument)
			if err != nil {
				return StructuralTupleProjection{}, fmt.Errorf("claim %s source: %w", resource.ResourceID, err)
			}
			subject, err := servingAuthorizationResource(resourcesByID, record.SubjectResourceID, protocol.ResourceEntity)
			if err != nil {
				return StructuralTupleProjection{}, fmt.Errorf("claim %s subject: %w", resource.ResourceID, err)
			}
			object, err := servingAuthorizationResource(resourcesByID, record.ObjectResourceID, protocol.ResourceEntity)
			if err != nil {
				return StructuralTupleProjection{}, fmt.Errorf("claim %s object: %w", resource.ResourceID, err)
			}
			addTuple(Tuple{User: orgObject, Relation: RelationOrganization, Object: resource.AuthorizationObject})
			addTuple(Tuple{User: source.AuthorizationObject, Relation: RelationSourceDocument, Object: resource.AuthorizationObject})
			addTuple(Tuple{User: subject.AuthorizationObject, Relation: RelationSubject, Object: resource.AuthorizationObject})
			addTuple(Tuple{User: object.AuthorizationObject, Relation: RelationObject, Object: resource.AuthorizationObject})

		case protocol.ResourceChunk, protocol.ResourceDerivedArtifact:
			// Chunks share their parent document authorization boundary and
			// derived artifacts are authorized via their supporting evidence;
			// neither maps to a separate OpenFGA object type.
			continue
		default:
			return StructuralTupleProjection{}, fmt.Errorf("%w: unsupported Catalog resource type %q", ErrInvalidRequest, resource.Type)
		}
	}

	tuples := make([]Tuple, 0, len(tupleSet))
	for tuple := range tupleSet {
		tuples = append(tuples, tuple)
	}
	sort.Slice(tuples, func(i, j int) bool { return tupleLess(tuples[i], tuples[j]) })

	result := StructuralTupleProjection{
		ProjectionVersion:   projection.Version,
		OrganizationObject:  orgObject,
		KnowledgeBaseObject: kbObject,
		Tuples:              tuples,
	}
	if err := result.Validate(); err != nil {
		return StructuralTupleProjection{}, err
	}
	return result, nil
}

// PlanStructuralTupleDelta computes the deterministic transactional TupleWriteRequest
// needed to reconcile current structural tuples into desired. Passing a zero-value
// current performs an initial bootstrap write of all desired structural tuples.
func PlanStructuralTupleDelta(
	storeID, modelID string,
	current, desired StructuralTupleProjection,
) (TupleWriteRequest, error) {
	if err := validateStoreID(storeID); err != nil {
		return TupleWriteRequest{}, err
	}
	if err := validateModelID(modelID); err != nil {
		return TupleWriteRequest{}, err
	}
	if err := desired.Validate(); err != nil {
		return TupleWriteRequest{}, fmt.Errorf("desired structural tuple projection: %w", err)
	}
	isBootstrap := current.ProjectionVersion == "" && current.OrganizationObject == "" &&
		current.KnowledgeBaseObject == "" && len(current.Tuples) == 0
	if !isBootstrap {
		if err := current.Validate(); err != nil {
			return TupleWriteRequest{}, fmt.Errorf("current structural tuple projection: %w", err)
		}
	}

	currentSet := make(map[Tuple]struct{}, len(current.Tuples))
	for _, tuple := range current.Tuples {
		currentSet[tuple] = struct{}{}
	}
	desiredSet := make(map[Tuple]struct{}, len(desired.Tuples))
	for _, tuple := range desired.Tuples {
		desiredSet[tuple] = struct{}{}
	}

	deletes := make([]Tuple, 0)
	for _, tuple := range current.Tuples {
		if _, keep := desiredSet[tuple]; !keep {
			deletes = append(deletes, tuple)
		}
	}
	writes := make([]Tuple, 0)
	for _, tuple := range desired.Tuples {
		if _, present := currentSet[tuple]; !present {
			writes = append(writes, tuple)
		}
	}
	sort.Slice(deletes, func(i, j int) bool { return tupleLess(deletes[i], deletes[j]) })
	sort.Slice(writes, func(i, j int) bool { return tupleLess(writes[i], writes[j]) })

	req := TupleWriteRequest{
		StoreID:              storeID,
		AuthorizationModelID: modelID,
		Writes:               writes,
		Deletes:              deletes,
	}
	if err := req.Validate(); err != nil {
		return TupleWriteRequest{}, err
	}
	return req, nil
}

func resolveEntitySourceDocument(
	resourcesByID map[protocol.ResourceID]catalog.ResourceMetadata,
	depID protocol.ResourceID,
) (catalog.ResourceMetadata, error) {
	dep, ok := resourcesByID[depID]
	if !ok || !dep.IsServing() {
		return catalog.ResourceMetadata{}, fmt.Errorf("%w: dependency %s is missing or not serving", ErrInvalidRequest, depID)
	}
	switch dep.Type {
	case protocol.ResourceDocument:
		return dep, nil
	case protocol.ResourceChunk:
		return servingAuthorizationResource(resourcesByID, dep.AuthorizationResourceID, protocol.ResourceDocument)
	default:
		return catalog.ResourceMetadata{}, fmt.Errorf("%w: dependency %s has unsupported type %s", ErrInvalidRequest, depID, dep.Type)
	}
}

func requireAuthorizationObjectType(resource catalog.ResourceMetadata, wantType string) error {
	ref, err := parseReference("authz_object", resource.AuthorizationObject, false)
	if err != nil {
		return err
	}
	if !isDirectType(ref, wantType) {
		return fmt.Errorf("%w: resource %s authz_object %q must have type %s", ErrInvalidRequest, resource.ResourceID, resource.AuthorizationObject, wantType)
	}
	return nil
}

func isStructuralRelation(relation string) bool {
	switch relation {
	case RelationOrganization, RelationParent, RelationSourceDocument, RelationSubject, RelationObject:
		return true
	default:
		return false
	}
}

func servingAuthorizationResource(
	resources map[protocol.ResourceID]catalog.ResourceMetadata,
	resourceID protocol.ResourceID,
	resourceType protocol.ResourceType,
) (catalog.ResourceMetadata, error) {
	resource, ok := resources[resourceID]
	if !ok || resource.Type != resourceType || !resource.IsServing() {
		return catalog.ResourceMetadata{}, fmt.Errorf("%w: referenced %s is not a serving %s", ErrInvalidRequest, resourceID, resourceType)
	}
	return resource, nil
}

func documentFolderChain(sourceKey string) []string {
	dir := path.Dir(strings.TrimSpace(sourceKey))
	if dir == "." || dir == "/" || dir == "sources" {
		return nil
	}
	rel := strings.TrimPrefix(dir, "sources/")
	if rel == "" || rel == "." || rel == "/" {
		return nil
	}
	segments := strings.Split(rel, "/")
	chain := make([]string, 0, len(segments))
	for i := range segments {
		if segments[i] == "" || segments[i] == "." || segments[i] == ".." {
			return nil
		}
		chain = append(chain, strings.Join(segments[:i+1], "/"))
	}
	return chain
}

func tupleLess(left, right Tuple) bool {
	if left.Object != right.Object {
		return left.Object < right.Object
	}
	if left.Relation != right.Relation {
		return left.Relation < right.Relation
	}
	return left.User < right.User
}
