package authorized

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/controlstore"
	"github.com/zzqDeco/knote/internal/protocol"
)

var (
	// ErrPermissionInvalidInput indicates an unsupported target type, malformed
	// target path/id, invalid relation, or invalid subject reference.
	ErrPermissionInvalidInput = errors.New("invalid permission input")
	// ErrLastOrganizationAdmin indicates an update would remove the last direct
	// administrator of the organization (anti-lockout protection).
	ErrLastOrganizationAdmin = errors.New("cannot remove the last organization admin")
)

const (
	PermissionTargetOrganization  = "organization"
	PermissionTargetGroup         = "group"
	PermissionTargetKnowledgeBase = "knowledge_base"
	PermissionTargetFolder        = "folder"
	PermissionTargetDocument      = "document"
)

// PermissionManagerOptions configures online delegated ReBAC permission
// governance backed by controlstore.Store + OpenFGA.
type PermissionManagerOptions struct {
	Control              controlstore.Store
	Authorizer           authz.Authorizer
	TupleWriter          authz.TupleWriter
	Scope                controlstore.Scope
	StoreID              string
	AuthorizationModelID string
	ReadOnly             bool
	OutboxDrainLimit     int
}

// PermissionEntry describes one direct non-structural ACL grant recorded in
// the authoritative controlstore ledger.
type PermissionEntry struct {
	Relation  string    `json:"relation"`
	Subject   string    `json:"subject"`
	GrantedBy string    `json:"granted_by,omitempty"`
	GrantedAt time.Time `json:"granted_at,omitempty"`
}

// PermissionGrantInput specifies one (relation, subject) tuple to grant or
// revoke on a permission target.
type PermissionGrantInput struct {
	Relation string `json:"relation"`
	Subject  string `json:"subject"`
}

// GetPermissionsRequest identifies a target whose direct ACL grants are queried.
type GetPermissionsRequest struct {
	TargetType string `json:"target_type"`
	Target     string `json:"target,omitempty"`
}

// UpdatePermissionsRequest atomically applies grants and/or revokes on one target.
type UpdatePermissionsRequest struct {
	TargetType string                 `json:"target_type"`
	Target     string                 `json:"target,omitempty"`
	Grants     []PermissionGrantInput `json:"grants,omitempty"`
	Revokes    []PermissionGrantInput `json:"revokes,omitempty"`
}

// PermissionsResult returns the authoritative direct grants and restriction
// status for a target object.
type PermissionsResult struct {
	TargetType string            `json:"target_type"`
	Target     string            `json:"target"`
	ObjectRef  string            `json:"object_ref"`
	Restricted bool              `json:"restricted"`
	Grants     []PermissionEntry `json:"grants"`
	AuthzEpoch int64             `json:"authz_epoch,omitempty"`
}

// PermissionManager enforces live delegated can_manage checks (plus org-admin
// fallback for group governance) before reading or mutating ACL grants.
type PermissionManager struct {
	control          controlstore.Store
	authorizer       authz.Authorizer
	tupleWriter      authz.TupleWriter
	scope            controlstore.Scope
	storeID          string
	modelID          string
	readOnly         bool
	outboxDrainLimit int
}

// NewPermissionManager validates options and constructs a PermissionManager.
func NewPermissionManager(opts PermissionManagerOptions) (*PermissionManager, error) {
	if opts.Control == nil {
		return nil, fmt.Errorf("permission manager requires controlstore.Store")
	}
	if opts.Authorizer == nil {
		return nil, fmt.Errorf("permission manager requires authz.Authorizer")
	}
	if !opts.ReadOnly && opts.TupleWriter == nil {
		return nil, fmt.Errorf("writable permission manager requires authz.TupleWriter")
	}
	if err := opts.Scope.Validate(); err != nil {
		return nil, fmt.Errorf("permission manager scope: %w", err)
	}
	if strings.TrimSpace(opts.AuthorizationModelID) == "" {
		return nil, fmt.Errorf("permission manager requires authorization_model_id")
	}
	if !opts.ReadOnly && strings.TrimSpace(opts.StoreID) == "" {
		return nil, fmt.Errorf("writable permission manager requires store_id")
	}
	drainLimit := opts.OutboxDrainLimit
	if drainLimit <= 0 {
		drainLimit = defaultOutboxDrainLimit
	}
	return &PermissionManager{
		control:          opts.Control,
		authorizer:       opts.Authorizer,
		tupleWriter:      opts.TupleWriter,
		scope:            opts.Scope,
		storeID:          opts.StoreID,
		modelID:          opts.AuthorizationModelID,
		readOnly:         opts.ReadOnly,
		outboxDrainLimit: drainLimit,
	}, nil
}

// ReadOnly reports whether permission mutations are disabled on this manager.
func (m *PermissionManager) ReadOnly() bool {
	return m != nil && m.readOnly
}

type resolvedPermissionTarget struct {
	targetType   string
	target       string
	objectRef    string
	folderExists bool
	folderChain  []string
	sourceKey    string
}

// GetPermissions inspects direct ACL grants on a target when the caller holds
// live can_manage permission (or organization#admin for group targets).
func (m *PermissionManager) GetPermissions(
	ctx context.Context,
	principalID string,
	req GetPermissionsRequest,
) (PermissionsResult, error) {
	if m == nil || ctx == nil {
		return PermissionsResult{}, ErrProtectedContentUnavailable
	}
	if err := ctx.Err(); err != nil {
		return PermissionsResult{}, err
	}
	userRef, err := validatePrincipalUserRef(principalID)
	if err != nil {
		return PermissionsResult{}, ErrProtectedContentUnavailable
	}

	resolved, err := m.resolveTarget(ctx, req.TargetType, req.Target)
	if err != nil {
		return PermissionsResult{}, err
	}
	if err := m.authorizeManageTarget(ctx, userRef, resolved); err != nil {
		return PermissionsResult{}, err
	}

	if resolved.targetType == PermissionTargetDocument {
		if _, err := m.control.GetDocumentByPath(ctx, m.scope.TenantID, m.scope.KnowledgeBaseID, resolved.sourceKey); err != nil {
			return PermissionsResult{}, ErrProtectedContentUnavailable
		}
	}

	wm, err := m.control.CurrentWatermark(ctx, m.scope.TenantID, m.scope.KnowledgeBaseID)
	if err != nil {
		return PermissionsResult{}, ErrProtectedContentUnavailable
	}
	if resolved.targetType == PermissionTargetFolder && !resolved.folderExists {
		return PermissionsResult{
			TargetType: resolved.targetType,
			Target:     resolved.target,
			ObjectRef:  resolved.objectRef,
			Restricted: false,
			Grants:     make([]PermissionEntry, 0),
			AuthzEpoch: wm.AuthzEpoch,
		}, nil
	}

	grants, err := m.control.ListACLGrants(ctx, m.scope.TenantID, m.scope.KnowledgeBaseID, resolved.objectRef)
	if err != nil {
		return PermissionsResult{}, ErrProtectedContentUnavailable
	}
	return buildPermissionsResult(resolved, grants, wm.AuthzEpoch), nil
}

// UpdatePermissions validates requested grants/revokes, enforces live
// can_manage permission BEFORE anti-lockout or folder creation, commits the
// atomic ACL ledger update, and drains the OpenFGA outbox synchronously.
func (m *PermissionManager) UpdatePermissions(
	ctx context.Context,
	principalID string,
	req UpdatePermissionsRequest,
) (PermissionsResult, error) {
	if m == nil || ctx == nil {
		return PermissionsResult{}, ErrProtectedContentUnavailable
	}
	if m.readOnly {
		return PermissionsResult{}, ErrReadOnlyInstance
	}
	if err := ctx.Err(); err != nil {
		return PermissionsResult{}, err
	}
	userRef, err := validatePrincipalUserRef(principalID)
	if err != nil {
		return PermissionsResult{}, ErrProtectedContentUnavailable
	}
	if len(req.Grants) == 0 && len(req.Revokes) == 0 {
		return PermissionsResult{}, fmt.Errorf("%w: at least one grant or revoke is required", ErrPermissionInvalidInput)
	}

	resolved, err := m.resolveTarget(ctx, req.TargetType, req.Target)
	if err != nil {
		return PermissionsResult{}, err
	}
	writes, deletes, err := validateAndBuildACLMutationInputs(resolved.targetType, resolved.objectRef, principalID, req.Grants, req.Revokes)
	if err != nil {
		return PermissionsResult{}, err
	}

	// Anti-oracle: authorize BEFORE EnsureFolder or ApplyACLMutation (ErrLastAdmin).
	if err := m.authorizeManageTarget(ctx, userRef, resolved); err != nil {
		return PermissionsResult{}, err
	}

	if resolved.targetType == PermissionTargetDocument {
		if _, err := m.control.GetDocumentByPath(ctx, m.scope.TenantID, m.scope.KnowledgeBaseID, resolved.sourceKey); err != nil {
			return PermissionsResult{}, ErrProtectedContentUnavailable
		}
	}

	if resolved.targetType == PermissionTargetFolder && !resolved.folderExists {
		if _, _, _, err := m.control.EnsureFolder(ctx, m.scope, resolved.target); err != nil {
			return PermissionsResult{}, mapPermissionControlError(err)
		}
		if err := m.drainOutbox(ctx); err != nil {
			return PermissionsResult{}, fmt.Errorf("sync folder structural tuples: %w", err)
		}
	}

	wm, _, err := m.control.ApplyACLMutation(ctx, controlstore.ACLMutationRequest{
		Scope:                m.scope,
		Writes:               writes,
		Deletes:              deletes,
		Actor:                principalID,
		PreventEmptyOrgAdmin: true,
	})
	if err != nil {
		return PermissionsResult{}, mapPermissionControlError(err)
	}
	if err := m.drainOutbox(ctx); err != nil {
		return PermissionsResult{}, fmt.Errorf("sync authorization tuples: %w", err)
	}

	grants, err := m.control.ListACLGrants(ctx, m.scope.TenantID, m.scope.KnowledgeBaseID, resolved.objectRef)
	if err != nil {
		return PermissionsResult{}, ErrProtectedContentUnavailable
	}
	return buildPermissionsResult(resolved, grants, wm.AuthzEpoch), nil
}

func (m *PermissionManager) resolveTarget(
	ctx context.Context,
	rawType string,
	rawTarget string,
) (resolvedPermissionTarget, error) {
	targetType := strings.ToLower(strings.TrimSpace(rawType))
	target := strings.TrimSpace(rawTarget)

	switch targetType {
	case PermissionTargetOrganization:
		if target == "" {
			target = m.scope.OrganizationID
		} else {
			target = strings.TrimPrefix(target, authz.TypeOrganization+":")
			if target != m.scope.OrganizationID {
				return resolvedPermissionTarget{}, fmt.Errorf("%w: organization target %q does not match active organization %q", ErrPermissionInvalidInput, rawTarget, m.scope.OrganizationID)
			}
		}
		return resolvedPermissionTarget{
			targetType: PermissionTargetOrganization,
			target:     m.scope.OrganizationID,
			objectRef:  authz.TypeOrganization + ":" + m.scope.OrganizationID,
		}, nil

	case PermissionTargetGroup:
		groupID := strings.TrimSpace(strings.TrimPrefix(target, authz.TypeGroup+":"))
		if err := validateSafeIDToken("group", groupID); err != nil {
			return resolvedPermissionTarget{}, err
		}
		return resolvedPermissionTarget{
			targetType: PermissionTargetGroup,
			target:     groupID,
			objectRef:  authz.TypeGroup + ":" + groupID,
		}, nil

	case PermissionTargetKnowledgeBase:
		if target == "" {
			target = m.scope.KnowledgeBaseID
		} else {
			target = strings.TrimPrefix(target, authz.TypeKnowledgeBase+":")
			if target != m.scope.KnowledgeBaseID {
				return resolvedPermissionTarget{}, fmt.Errorf("%w: knowledge_base target %q does not match active knowledge base %q", ErrPermissionInvalidInput, rawTarget, m.scope.KnowledgeBaseID)
			}
		}
		return resolvedPermissionTarget{
			targetType: PermissionTargetKnowledgeBase,
			target:     m.scope.KnowledgeBaseID,
			objectRef:  authz.TypeKnowledgeBase + ":" + m.scope.KnowledgeBaseID,
		}, nil

	case PermissionTargetFolder:
		relFolder, folderChain, err := controlstore.NormalizeFolderPath(target)
		if err != nil {
			return resolvedPermissionTarget{}, fmt.Errorf("%w: %v", ErrPermissionInvalidInput, err)
		}
		folderObj, err := authz.CanonicalFolderObject(m.scope.KnowledgeBaseID, relFolder)
		if err != nil {
			return resolvedPermissionTarget{}, fmt.Errorf("%w: %v", ErrPermissionInvalidInput, err)
		}
		folders, err := m.control.ListFolders(ctx, m.scope.TenantID, m.scope.KnowledgeBaseID, "")
		if err != nil {
			return resolvedPermissionTarget{}, ErrProtectedContentUnavailable
		}
		exists := false
		for _, f := range folders {
			if f.FolderPath == relFolder {
				exists = true
				break
			}
		}
		return resolvedPermissionTarget{
			targetType:   PermissionTargetFolder,
			target:       relFolder,
			objectRef:    folderObj,
			folderExists: exists,
			folderChain:  folderChain,
		}, nil

	case PermissionTargetDocument:
		sourceKey, displayPath, _, err := controlstore.NormalizeDocumentPath(target)
		if err != nil {
			return resolvedPermissionTarget{}, fmt.Errorf("%w: %v", ErrPermissionInvalidInput, err)
		}
		docID, err := protocol.NewStableResourceID(m.scope.TenantID, m.scope.KnowledgeBaseID, protocol.ResourceDocument, sourceKey)
		if err != nil {
			return resolvedPermissionTarget{}, fmt.Errorf("%w: %v", ErrPermissionInvalidInput, err)
		}
		return resolvedPermissionTarget{
			targetType: PermissionTargetDocument,
			target:     displayPath,
			objectRef:  authz.TypeDocument + ":" + string(docID),
			sourceKey:  sourceKey,
		}, nil

	default:
		return resolvedPermissionTarget{}, fmt.Errorf("%w: unsupported target_type %q", ErrPermissionInvalidInput, rawType)
	}
}

func (m *PermissionManager) authorizeManageTarget(
	ctx context.Context,
	userRef string,
	resolved resolvedPermissionTarget,
) error {
	switch resolved.targetType {
	case PermissionTargetGroup:
		allowed, err := m.checkSingle(ctx, userRef, authz.RelationCanManage, resolved.objectRef)
		if err != nil {
			return ErrProtectedContentUnavailable
		}
		if allowed {
			return nil
		}
		orgObj := authz.TypeOrganization + ":" + m.scope.OrganizationID
		orgAllowed, err := m.checkSingle(ctx, userRef, authz.RelationCanManage, orgObj)
		if err != nil || !orgAllowed {
			return ErrProtectedContentUnavailable
		}
		return nil

	case PermissionTargetFolder:
		authObj := resolved.objectRef
		if !resolved.folderExists {
			var err error
			authObj, err = m.deepestExistingParentObject(ctx, resolved.folderChain)
			if err != nil {
				return ErrProtectedContentUnavailable
			}
		}
		allowed, err := m.checkSingle(ctx, userRef, authz.RelationCanManage, authObj)
		if err != nil || !allowed {
			return ErrProtectedContentUnavailable
		}
		return nil

	default:
		allowed, err := m.checkSingle(ctx, userRef, authz.RelationCanManage, resolved.objectRef)
		if err != nil || !allowed {
			return ErrProtectedContentUnavailable
		}
		return nil
	}
}

func (m *PermissionManager) deepestExistingParentObject(ctx context.Context, folderChain []string) (string, error) {
	kbObj := authz.TypeKnowledgeBase + ":" + m.scope.KnowledgeBaseID
	if len(folderChain) == 0 {
		return kbObj, nil
	}
	folders, err := m.control.ListFolders(ctx, m.scope.TenantID, m.scope.KnowledgeBaseID, "")
	if err != nil {
		return "", err
	}
	byPath := make(map[string]controlstore.FolderRecord, len(folders))
	for _, f := range folders {
		byPath[f.FolderPath] = f
	}
	for i := len(folderChain) - 1; i >= 0; i-- {
		if existing, ok := byPath[folderChain[i]]; ok {
			return existing.AuthzObject, nil
		}
	}
	return kbObj, nil
}

func (m *PermissionManager) checkSingle(ctx context.Context, userRef, relation, objectRef string) (bool, error) {
	dec, err := m.authorizer.Check(ctx, authz.CheckRequest{
		User:                 userRef,
		Relation:             relation,
		Object:               objectRef,
		AuthorizationModelID: m.modelID,
		Consistency:          authz.ConsistencyHigherConsistency,
	})
	if err != nil {
		return false, err
	}
	if dec.AuthorizationModelID != m.modelID {
		return false, authz.ErrModelMismatch
	}
	return dec.Allowed, nil
}

func (m *PermissionManager) drainOutbox(ctx context.Context) error {
	for round := 0; round < maxOutboxDrainRounds; round++ {
		n, err := controlstore.DrainFGAOutbox(ctx, m.control, m.storeID, m.modelID, m.tupleWriter, m.outboxDrainLimit)
		if err != nil {
			return err
		}
		if n < m.outboxDrainLimit {
			return nil
		}
	}
	return fmt.Errorf("openfga outbox drain did not converge within %d rounds", maxOutboxDrainRounds)
}

func validateAndBuildACLMutationInputs(
	targetType string,
	objectRef string,
	actor string,
	grants []PermissionGrantInput,
	revokes []PermissionGrantInput,
) ([]controlstore.ACLGrant, []authz.Tuple, error) {
	type key struct {
		relation string
		subject  string
	}
	grantSet := make(map[key]struct{}, len(grants))
	writes := make([]controlstore.ACLGrant, 0, len(grants))
	for _, g := range grants {
		rel := strings.TrimSpace(g.Relation)
		subj := strings.TrimSpace(g.Subject)
		if err := validateTargetRelationSubject(targetType, rel, subj); err != nil {
			return nil, nil, err
		}
		k := key{relation: rel, subject: subj}
		if _, dup := grantSet[k]; dup {
			continue
		}
		grantSet[k] = struct{}{}
		writes = append(writes, controlstore.ACLGrant{
			ObjectRef:  objectRef,
			Relation:   rel,
			SubjectRef: subj,
			GrantedBy:  actor,
		})
	}

	revokeSet := make(map[key]struct{}, len(revokes))
	deletes := make([]authz.Tuple, 0, len(revokes))
	for _, r := range revokes {
		rel := strings.TrimSpace(r.Relation)
		subj := strings.TrimSpace(r.Subject)
		if err := validateTargetRelationSubject(targetType, rel, subj); err != nil {
			return nil, nil, err
		}
		k := key{relation: rel, subject: subj}
		if _, overlap := grantSet[k]; overlap {
			return nil, nil, fmt.Errorf("%w: (%s, %s) cannot appear in both grants and revokes", ErrPermissionInvalidInput, rel, subj)
		}
		if _, dup := revokeSet[k]; dup {
			continue
		}
		revokeSet[k] = struct{}{}
		deletes = append(deletes, authz.Tuple{
			User:     subj,
			Relation: rel,
			Object:   objectRef,
		})
	}
	return writes, deletes, nil
}

func validateTargetRelationSubject(targetType, relation, subject string) error {
	switch targetType {
	case PermissionTargetOrganization:
		if relation != authz.RelationAdmin && relation != authz.RelationMember {
			return fmt.Errorf("%w: relation %q is not valid for organization", ErrPermissionInvalidInput, relation)
		}
		return validateUserOrGroupMemberSubject(subject)

	case PermissionTargetGroup:
		if relation != authz.RelationManager && relation != authz.RelationMember {
			return fmt.Errorf("%w: relation %q is not valid for group", ErrPermissionInvalidInput, relation)
		}
		return validateConcreteUserSubject(subject)

	case PermissionTargetKnowledgeBase:
		switch relation {
		case authz.RelationManager, authz.RelationEditor, authz.RelationViewer:
			return validateUserOrGroupMemberSubject(subject)
		default:
			return fmt.Errorf("%w: relation %q is not valid for knowledge_base", ErrPermissionInvalidInput, relation)
		}

	case PermissionTargetFolder, PermissionTargetDocument:
		switch relation {
		case authz.RelationManager, authz.RelationEditor, authz.RelationViewer:
			return validateUserOrGroupMemberSubject(subject)
		case authz.RelationRestricted:
			if subject != authz.TypeUser+":*" {
				return fmt.Errorf("%w: restricted relation requires subject %q", ErrPermissionInvalidInput, authz.TypeUser+":*")
			}
			return nil
		default:
			return fmt.Errorf("%w: relation %q is not valid for %s", ErrPermissionInvalidInput, relation, targetType)
		}

	default:
		return fmt.Errorf("%w: unsupported target_type %q", ErrPermissionInvalidInput, targetType)
	}
}

func validateConcreteUserSubject(subject string) error {
	id, ok := strings.CutPrefix(subject, authz.TypeUser+":")
	if !ok || id == "" {
		return fmt.Errorf("%w: subject %q must be user:<id>", ErrPermissionInvalidInput, subject)
	}
	if err := authz.ValidateConcreteUserID(id); err != nil {
		return fmt.Errorf("%w: %v", ErrPermissionInvalidInput, err)
	}
	return nil
}

func validateUserOrGroupMemberSubject(subject string) error {
	if strings.HasPrefix(subject, authz.TypeUser+":") {
		return validateConcreteUserSubject(subject)
	}
	if strings.HasPrefix(subject, authz.TypeGroup+":") {
		rest := strings.TrimPrefix(subject, authz.TypeGroup+":")
		groupID, ok := strings.CutSuffix(rest, "#"+authz.RelationMember)
		if !ok {
			return fmt.Errorf("%w: group subject %q must use group:<id>#member", ErrPermissionInvalidInput, subject)
		}
		return validateSafeIDToken("group", groupID)
	}
	return fmt.Errorf("%w: subject %q must be user:<id> or group:<id>#member", ErrPermissionInvalidInput, subject)
}

func validateSafeIDToken(name, val string) error {
	if val == "" || len(val) > 128 {
		return fmt.Errorf("%w: %s must be between 1 and 128 characters", ErrPermissionInvalidInput, name)
	}
	for _, r := range val {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == ':' || r == '#' || r == '*' || r == '/' || r == '\\' {
			return fmt.Errorf("%w: %s %q contains invalid character %q", ErrPermissionInvalidInput, name, val, r)
		}
	}
	return nil
}

func buildPermissionsResult(resolved resolvedPermissionTarget, grants []controlstore.ACLGrant, epoch int64) PermissionsResult {
	entries := make([]PermissionEntry, 0, len(grants))
	restricted := false
	for _, g := range grants {
		if g.Relation == authz.RelationRestricted && g.SubjectRef == authz.TypeUser+":*" {
			restricted = true
		}
		entries = append(entries, PermissionEntry{
			Relation:  g.Relation,
			Subject:   g.SubjectRef,
			GrantedBy: g.GrantedBy,
			GrantedAt: g.GrantedAt,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Relation != entries[j].Relation {
			return entries[i].Relation < entries[j].Relation
		}
		return entries[i].Subject < entries[j].Subject
	})
	return PermissionsResult{
		TargetType: resolved.targetType,
		Target:     resolved.target,
		ObjectRef:  resolved.objectRef,
		Restricted: restricted,
		Grants:     entries,
		AuthzEpoch: epoch,
	}
}

func mapPermissionControlError(err error) error {
	switch {
	case errors.Is(err, controlstore.ErrLastAdmin):
		return ErrLastOrganizationAdmin
	case errors.Is(err, controlstore.ErrInvalidInput):
		return fmt.Errorf("%w: %v", ErrPermissionInvalidInput, err)
	default:
		return ErrProtectedContentUnavailable
	}
}
