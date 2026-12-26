package authz

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/zzqDeco/knote/internal/catalog"
	"github.com/zzqDeco/knote/internal/protocol"
	"gopkg.in/yaml.v3"
)

const (
	ACLPolicyVersion         = 1
	ACLReconcileStateVersion = 1
)

// ACLPolicy is the declarative workspace ACL file format (.knote/acl.yaml)
// managing human/IdP OpenFGA grants separately from structural tuples.
type ACLPolicy struct {
	Version       int                            `yaml:"version"`
	Organization  string                         `yaml:"organization"`
	Admins        []string                       `yaml:"admins,omitempty"`
	Members       []string                       `yaml:"members,omitempty"`
	Groups        map[string][]string            `yaml:"groups,omitempty"`
	GroupManagers map[string][]string            `yaml:"group_managers,omitempty"`
	KnowledgeBase ACLGrantBlock                  `yaml:"knowledge_base,omitempty"`
	Folders       map[string]ACLScopedGrantBlock `yaml:"folders,omitempty"`
	Documents     map[string]ACLScopedGrantBlock `yaml:"documents,omitempty"`
}

// ACLGrantBlock defines direct viewer, editor, and manager principals on a knowledge base.
type ACLGrantBlock struct {
	Viewers  []string `yaml:"viewers,omitempty"`
	Editors  []string `yaml:"editors,omitempty"`
	Managers []string `yaml:"managers,omitempty"`
}

// ACLScopedGrantBlock defines viewer, editor, manager, and inheritance-restriction
// rules on a folder or document.
type ACLScopedGrantBlock struct {
	Viewers    []string `yaml:"viewers,omitempty"`
	Editors    []string `yaml:"editors,omitempty"`
	Managers   []string `yaml:"managers,omitempty"`
	Restricted bool     `yaml:"restricted,omitempty"`
}

// ACLTupleProjection is the canonical sorted snapshot of non-structural ACL
// tuples compiled from an ACLPolicy against a published Catalog projection.
type ACLTupleProjection struct {
	ProjectionVersion   string  `json:"projection_version"`
	OrganizationObject  string  `json:"organization_object"`
	KnowledgeBaseObject string  `json:"knowledge_base_object"`
	Tuples              []Tuple `json:"tuples"`
}

// ACLReconcileState persists the last successfully reconciled declarative ACL
// tuple snapshot (.knote/openfga_acl_state.json) so subsequent syncs compute
// exact writes and deletes.
type ACLReconcileState struct {
	Version              int                `json:"version"`
	StoreID              string             `json:"store_id"`
	AuthorizationModelID string             `json:"authorization_model_id"`
	Projection           ACLTupleProjection `json:"projection"`
	UpdatedAt            time.Time          `json:"updated_at"`
}

// ParseACLPolicy strictly decodes a YAML workspace ACL policy, rejecting
// unknown fields and trailing documents.
func ParseACLPolicy(data []byte) (ACLPolicy, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return ACLPolicy{}, fmt.Errorf("%w: ACL policy is empty", ErrInvalidRequest)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var policy ACLPolicy
	if err := dec.Decode(&policy); err != nil {
		return ACLPolicy{}, fmt.Errorf("%w: decode ACL policy: %v", ErrInvalidRequest, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return ACLPolicy{}, fmt.Errorf("%w: ACL policy must contain a single YAML document", ErrInvalidRequest)
	}
	if err := policy.Validate(); err != nil {
		return ACLPolicy{}, err
	}
	return policy, nil
}

// LoadACLPolicyFile reads and strictly parses an ACL policy from a regular
// (non-symlink) file on disk.
func LoadACLPolicyFile(path string) (ACLPolicy, error) {
	cleaned, err := validateStateFilePath(path)
	if err != nil {
		return ACLPolicy{}, err
	}
	info, err := os.Lstat(cleaned)
	if err != nil {
		return ACLPolicy{}, fmt.Errorf("stat ACL policy file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return ACLPolicy{}, fmt.Errorf("%w: ACL policy file %q must be a regular file", ErrInvalidRequest, cleaned)
	}
	data, err := os.ReadFile(cleaned)
	if err != nil {
		return ACLPolicy{}, fmt.Errorf("read ACL policy file: %w", err)
	}
	return ParseACLPolicy(data)
}

// Validate checks schema version and top-level identifiers on an ACLPolicy.
func (p ACLPolicy) Validate() error {
	if p.Version != ACLPolicyVersion {
		return fmt.Errorf("%w: ACL policy version must be %d", ErrInvalidRequest, ACLPolicyVersion)
	}
	if err := validateToken("organization", p.Organization); err != nil {
		return err
	}
	if err := validateObject("organization_object", TypeOrganization+":"+p.Organization); err != nil {
		return err
	}
	return nil
}

// Validate checks canonical ordering, ACL-only (non-structural) relations, and
// OpenFGA model tuple validity.
func (p ACLTupleProjection) Validate() error {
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
	for index, tuple := range p.Tuples {
		if err := tuple.Validate(); err != nil {
			return fmt.Errorf("ACL tuple %d: %w", index, err)
		}
		if isStructuralRelation(tuple.Relation) {
			return fmt.Errorf("%w: structural relation %q is forbidden in declarative ACL projection", ErrInvalidRequest, tuple.Relation)
		}
		if index > 0 && tupleLess(tuple, p.Tuples[index-1]) {
			return fmt.Errorf("%w: ACL tuples are not in canonical order", ErrInvalidRequest)
		}
		if _, duplicate := seen[tuple]; duplicate {
			return fmt.Errorf("%w: duplicate ACL tuple", ErrInvalidRequest)
		}
		seen[tuple] = struct{}{}
	}
	return ValidateTuples(p.Tuples)
}

// CompileACLPolicyTuples compiles a declarative workspace ACL policy against a
// published Catalog projection into canonical non-structural OpenFGA tuples.
// Every referenced folder and document path must exist in the published
// projection; structural ownership/parent edges are never emitted.
func CompileACLPolicyTuples(
	policy ACLPolicy,
	projection catalog.Projection,
) (ACLTupleProjection, error) {
	if err := policy.Validate(); err != nil {
		return ACLTupleProjection{}, err
	}
	if err := projection.Validate(); err != nil {
		return ACLTupleProjection{}, err
	}
	if projection.State != catalog.StatePublished {
		return ACLTupleProjection{}, fmt.Errorf("%w: ACL compilation requires a published Catalog", ErrInvalidRequest)
	}

	orgObject := TypeOrganization + ":" + policy.Organization
	kbObject := TypeKnowledgeBase + ":" + projection.Scope.KnowledgeBaseID
	if err := validateObject("knowledge_base_object", kbObject); err != nil {
		return ACLTupleProjection{}, err
	}

	docObjByPath := make(map[string]string)
	folderObjByRelDir := make(map[string]string)
	for _, resource := range projection.Resources {
		if !resource.IsServing() || resource.Type != protocol.ResourceDocument {
			continue
		}
		if err := requireAuthorizationObjectType(resource, TypeDocument); err != nil {
			return ACLTupleProjection{}, err
		}
		docObjByPath[resource.SourceKey] = resource.AuthorizationObject
		for _, relFolder := range documentFolderChain(resource.SourceKey) {
			if _, ok := folderObjByRelDir[relFolder]; ok {
				continue
			}
			folderObj, err := CanonicalFolderObject(projection.Scope.KnowledgeBaseID, relFolder)
			if err != nil {
				return ACLTupleProjection{}, err
			}
			folderObjByRelDir[relFolder] = folderObj
		}
	}

	tupleSet := make(map[Tuple]struct{})
	addTuple := func(t Tuple) error {
		if isStructuralRelation(t.Relation) {
			return fmt.Errorf("%w: structural relation %q is forbidden in ACL policy", ErrInvalidRequest, t.Relation)
		}
		if err := t.Validate(); err != nil {
			return err
		}
		tupleSet[t] = struct{}{}
		return nil
	}

	// Groups: group:<id>#member@user:<uid>
	groupNames := make([]string, 0, len(policy.Groups))
	for groupName := range policy.Groups {
		groupNames = append(groupNames, groupName)
	}
	sort.Strings(groupNames)
	for _, groupName := range groupNames {
		if err := validateToken("group", groupName); err != nil {
			return ACLTupleProjection{}, err
		}
		groupObj := TypeGroup + ":" + groupName
		if err := validateObject("group_object", groupObj); err != nil {
			return ACLTupleProjection{}, err
		}
		for _, rawMember := range policy.Groups[groupName] {
			userSubject, err := normalizeDirectUserSubject(rawMember)
			if err != nil {
				return ACLTupleProjection{}, fmt.Errorf("group %q member %q: %w", groupName, rawMember, err)
			}
			if err := addTuple(Tuple{User: userSubject, Relation: RelationMember, Object: groupObj}); err != nil {
				return ACLTupleProjection{}, err
			}
		}
	}

	// Group managers: group:<id>#manager@user:<uid>
	groupManagerNames := make([]string, 0, len(policy.GroupManagers))
	for groupName := range policy.GroupManagers {
		groupManagerNames = append(groupManagerNames, groupName)
	}
	sort.Strings(groupManagerNames)
	for _, groupName := range groupManagerNames {
		if err := validateToken("group", groupName); err != nil {
			return ACLTupleProjection{}, err
		}
		groupObj := TypeGroup + ":" + groupName
		if err := validateObject("group_object", groupObj); err != nil {
			return ACLTupleProjection{}, err
		}
		for _, rawManager := range policy.GroupManagers[groupName] {
			userSubject, err := normalizeDirectUserSubject(rawManager)
			if err != nil {
				return ACLTupleProjection{}, fmt.Errorf("group %q manager %q: %w", groupName, rawManager, err)
			}
			if err := addTuple(Tuple{User: userSubject, Relation: RelationManager, Object: groupObj}); err != nil {
				return ACLTupleProjection{}, err
			}
		}
	}

	// Organization admins: organization:<org>#admin@(user:<id>|group:<id>#member)
	for _, rawAdmin := range policy.Admins {
		subject, err := normalizeGrantSubject(rawAdmin)
		if err != nil {
			return ACLTupleProjection{}, fmt.Errorf("organization admin %q: %w", rawAdmin, err)
		}
		if err := addTuple(Tuple{User: subject, Relation: RelationAdmin, Object: orgObject}); err != nil {
			return ACLTupleProjection{}, err
		}
	}

	// Organization members: organization:<org>#member@(user:<id>|group:<id>#member)
	for _, rawMember := range policy.Members {
		subject, err := normalizeGrantSubject(rawMember)
		if err != nil {
			return ACLTupleProjection{}, fmt.Errorf("organization member %q: %w", rawMember, err)
		}
		if err := addTuple(Tuple{User: subject, Relation: RelationMember, Object: orgObject}); err != nil {
			return ACLTupleProjection{}, err
		}
	}

	// Knowledge base viewer/editor/manager grants.
	for _, rawViewer := range policy.KnowledgeBase.Viewers {
		subject, err := normalizeGrantSubject(rawViewer)
		if err != nil {
			return ACLTupleProjection{}, fmt.Errorf("knowledge_base viewer %q: %w", rawViewer, err)
		}
		if err := addTuple(Tuple{User: subject, Relation: RelationViewer, Object: kbObject}); err != nil {
			return ACLTupleProjection{}, err
		}
	}
	for _, rawEditor := range policy.KnowledgeBase.Editors {
		subject, err := normalizeGrantSubject(rawEditor)
		if err != nil {
			return ACLTupleProjection{}, fmt.Errorf("knowledge_base editor %q: %w", rawEditor, err)
		}
		if err := addTuple(Tuple{User: subject, Relation: RelationEditor, Object: kbObject}); err != nil {
			return ACLTupleProjection{}, err
		}
	}
	for _, rawManager := range policy.KnowledgeBase.Managers {
		subject, err := normalizeGrantSubject(rawManager)
		if err != nil {
			return ACLTupleProjection{}, fmt.Errorf("knowledge_base manager %q: %w", rawManager, err)
		}
		if err := addTuple(Tuple{User: subject, Relation: RelationManager, Object: kbObject}); err != nil {
			return ACLTupleProjection{}, err
		}
	}

	// Folder grants and restrictions (fail closed on unknown folders).
	folderKeys := make([]string, 0, len(policy.Folders))
	for key := range policy.Folders {
		folderKeys = append(folderKeys, key)
	}
	sort.Strings(folderKeys)
	seenFolderRel := make(map[string]string, len(folderKeys))
	for _, rawFolder := range folderKeys {
		relDir, err := canonicalFolderRelativeDir(rawFolder)
		if err != nil {
			return ACLTupleProjection{}, fmt.Errorf("folder %q: %w", rawFolder, err)
		}
		if prev, dup := seenFolderRel[relDir]; dup {
			return ACLTupleProjection{}, fmt.Errorf("%w: duplicate folder ACL entry %q and %q", ErrInvalidRequest, prev, rawFolder)
		}
		seenFolderRel[relDir] = rawFolder
		folderObj, ok := folderObjByRelDir[relDir]
		if !ok {
			return ACLTupleProjection{}, fmt.Errorf("%w: folder %q does not match any published document directory", ErrInvalidRequest, rawFolder)
		}
		block := policy.Folders[rawFolder]
		if err := applyScopedACLBlock(addTuple, "folder "+rawFolder, folderObj, block); err != nil {
			return ACLTupleProjection{}, err
		}
	}

	// Document grants and restrictions (fail closed on unknown documents).
	docKeys := make([]string, 0, len(policy.Documents))
	for key := range policy.Documents {
		docKeys = append(docKeys, key)
	}
	sort.Strings(docKeys)
	seenDocPath := make(map[string]string, len(docKeys))
	for _, rawDoc := range docKeys {
		normalized, err := protocol.NormalizeQueryPathPrefix(rawDoc)
		if err != nil || strings.HasSuffix(normalized, "/") {
			return ACLTupleProjection{}, fmt.Errorf("%w: document path %q must reference a file inside sources/", ErrInvalidRequest, rawDoc)
		}
		if prev, dup := seenDocPath[normalized]; dup {
			return ACLTupleProjection{}, fmt.Errorf("%w: duplicate document ACL entry %q and %q", ErrInvalidRequest, prev, rawDoc)
		}
		seenDocPath[normalized] = rawDoc
		docObj, ok := docObjByPath[normalized]
		if !ok {
			return ACLTupleProjection{}, fmt.Errorf("%w: document %q does not exist in published projection", ErrInvalidRequest, rawDoc)
		}
		block := policy.Documents[rawDoc]
		if err := applyScopedACLBlock(addTuple, "document "+rawDoc, docObj, block); err != nil {
			return ACLTupleProjection{}, err
		}
	}

	tuples := make([]Tuple, 0, len(tupleSet))
	for tuple := range tupleSet {
		tuples = append(tuples, tuple)
	}
	sort.Slice(tuples, func(i, j int) bool { return tupleLess(tuples[i], tuples[j]) })

	result := ACLTupleProjection{
		ProjectionVersion:   projection.Version,
		OrganizationObject:  orgObject,
		KnowledgeBaseObject: kbObject,
		Tuples:              tuples,
	}
	if err := result.Validate(); err != nil {
		return ACLTupleProjection{}, err
	}
	return result, nil
}

func applyScopedACLBlock(
	addTuple func(Tuple) error,
	label string,
	object string,
	block ACLScopedGrantBlock,
) error {
	if block.Restricted {
		if err := addTuple(Tuple{User: TypeUser + ":*", Relation: RelationRestricted, Object: object}); err != nil {
			return fmt.Errorf("%s restricted: %w", label, err)
		}
	}
	for _, rawViewer := range block.Viewers {
		subject, err := normalizeGrantSubject(rawViewer)
		if err != nil {
			return fmt.Errorf("%s viewer %q: %w", label, rawViewer, err)
		}
		if err := addTuple(Tuple{User: subject, Relation: RelationViewer, Object: object}); err != nil {
			return err
		}
	}
	for _, rawEditor := range block.Editors {
		subject, err := normalizeGrantSubject(rawEditor)
		if err != nil {
			return fmt.Errorf("%s editor %q: %w", label, rawEditor, err)
		}
		if err := addTuple(Tuple{User: subject, Relation: RelationEditor, Object: object}); err != nil {
			return err
		}
	}
	for _, rawManager := range block.Managers {
		subject, err := normalizeGrantSubject(rawManager)
		if err != nil {
			return fmt.Errorf("%s manager %q: %w", label, rawManager, err)
		}
		if err := addTuple(Tuple{User: subject, Relation: RelationManager, Object: object}); err != nil {
			return err
		}
	}
	return nil
}

func normalizeDirectUserSubject(raw string) (string, error) {
	if strings.TrimSpace(raw) != raw || raw == "" {
		return "", fmt.Errorf("%w: user subject is empty or has whitespace", ErrInvalidRequest)
	}
	candidate := raw
	if !strings.Contains(candidate, ":") {
		candidate = TypeUser + ":" + candidate
	}
	ref, err := parseReference("user", candidate, false)
	if err != nil {
		return "", err
	}
	if !isDirectUser(ref) {
		return "", fmt.Errorf("%w: expected concrete user:<id>, got %q", ErrInvalidRequest, raw)
	}
	return candidate, nil
}

func normalizeGrantSubject(raw string) (string, error) {
	if strings.TrimSpace(raw) != raw || raw == "" {
		return "", fmt.Errorf("%w: principal is empty or has whitespace", ErrInvalidRequest)
	}
	candidate := raw
	switch {
	case strings.HasPrefix(candidate, TypeGroup+":") && !strings.Contains(candidate, "#"):
		candidate = candidate + "#" + RelationMember
	case !strings.Contains(candidate, ":"):
		candidate = TypeUser + ":" + candidate
	}
	ref, err := parseReference("principal", candidate, true)
	if err != nil {
		return "", err
	}
	if !(isDirectUser(ref) || isGroupMemberset(ref)) {
		return "", fmt.Errorf("%w: principal %q must be user:<id> or group:<id>#member", ErrInvalidRequest, raw)
	}
	return candidate, nil
}

// Validate verifies the ACL reconcile state schema, OpenFGA IDs, projection,
// and timestamp.
func (s ACLReconcileState) Validate() error {
	if s.Version != ACLReconcileStateVersion {
		return fmt.Errorf("%w: ACL reconcile state version must be %d", ErrInvalidRequest, ACLReconcileStateVersion)
	}
	if err := validateStoreID(s.StoreID); err != nil {
		return err
	}
	if err := validateModelID(s.AuthorizationModelID); err != nil {
		return err
	}
	if err := s.Projection.Validate(); err != nil {
		return fmt.Errorf("ACL reconcile state projection: %w", err)
	}
	if s.UpdatedAt.IsZero() {
		return fmt.Errorf("%w: updated_at is required", ErrInvalidRequest)
	}
	return nil
}

// LoadACLReconcileState loads persisted ACL reconcile state. Missing files
// return (zero, false, nil); symlinks or invalid files fail closed.
func LoadACLReconcileState(path string) (ACLReconcileState, bool, error) {
	cleaned, err := validateStateFilePath(path)
	if err != nil {
		return ACLReconcileState{}, false, err
	}
	info, err := os.Lstat(cleaned)
	if errors.Is(err, os.ErrNotExist) {
		return ACLReconcileState{}, false, nil
	}
	if err != nil {
		return ACLReconcileState{}, false, fmt.Errorf("stat ACL reconcile state: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return ACLReconcileState{}, false, fmt.Errorf("%w: ACL reconcile state %q must be a regular file", ErrInvalidRequest, cleaned)
	}
	data, err := os.ReadFile(cleaned)
	if err != nil {
		return ACLReconcileState{}, false, fmt.Errorf("read ACL reconcile state: %w", err)
	}
	var state ACLReconcileState
	if err := json.Unmarshal(data, &state); err != nil {
		return ACLReconcileState{}, false, fmt.Errorf("decode ACL reconcile state: %w", err)
	}
	if err := state.Validate(); err != nil {
		return ACLReconcileState{}, false, err
	}
	return state, true, nil
}

// SaveACLReconcileState atomically writes validated ACL reconciliation state.
func SaveACLReconcileState(path string, state ACLReconcileState) error {
	cleaned, err := validateStateFilePath(path)
	if err != nil {
		return err
	}
	if err := state.Validate(); err != nil {
		return err
	}
	if info, err := os.Lstat(cleaned); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("%w: ACL reconcile state %q must be a regular file", ErrInvalidRequest, cleaned)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat ACL reconcile state: %w", err)
	}
	dir := filepath.Dir(cleaned)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create ACL reconcile state directory: %w", err)
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode ACL reconcile state: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".openfga_acl_state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary ACL reconcile state: %w", err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temporary ACL reconcile state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temporary ACL reconcile state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary ACL reconcile state: %w", err)
	}
	if err := replaceStateFile(tmpPath, cleaned, os.Rename); err != nil {
		return err
	}
	cleanupTmp = false
	if runtime.GOOS != "windows" {
		if d, err := os.Open(dir); err == nil {
			_ = d.Sync()
			_ = d.Close()
		}
	}
	return nil
}

// PreviousACLProjectionForScope returns the previous ACL tuple snapshot when
// store, model, organization, and knowledge base scopes match; otherwise returns
// a zero projection so the sync bootstraps cleanly.
func PreviousACLProjectionForScope(
	state ACLReconcileState,
	hasState bool,
	storeID, modelID string,
	desired ACLTupleProjection,
) ACLTupleProjection {
	if !hasState {
		return ACLTupleProjection{}
	}
	if state.StoreID != storeID ||
		state.AuthorizationModelID != modelID ||
		state.Projection.OrganizationObject != desired.OrganizationObject ||
		state.Projection.KnowledgeBaseObject != desired.KnowledgeBaseObject {
		return ACLTupleProjection{}
	}
	return state.Projection
}

// PlanACLTupleDelta computes deterministic Writes and Deletes to reconcile
// current ACL tuples into desired ACL tuples.
func PlanACLTupleDelta(
	storeID, modelID string,
	current, desired ACLTupleProjection,
) (TupleWriteRequest, error) {
	if err := validateStoreID(storeID); err != nil {
		return TupleWriteRequest{}, err
	}
	if err := validateModelID(modelID); err != nil {
		return TupleWriteRequest{}, err
	}
	if err := desired.Validate(); err != nil {
		return TupleWriteRequest{}, fmt.Errorf("desired ACL tuple projection: %w", err)
	}
	isBootstrap := current.ProjectionVersion == "" && current.OrganizationObject == "" &&
		current.KnowledgeBaseObject == "" && len(current.Tuples) == 0
	if !isBootstrap {
		if err := current.Validate(); err != nil {
			return TupleWriteRequest{}, fmt.Errorf("current ACL tuple projection: %w", err)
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
