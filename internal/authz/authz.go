package authz

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/zzqDeco/knote/internal/protocol"
)

const (
	APITokenEnv = "KNOTE_OPENFGA_API_TOKEN"
	// MaxBatchChecks matches the pinned OpenFGA SDK's physical server batch size
	// so one accepted logical batch cannot be split into multiple HTTP RPCs.
	MaxBatchChecks = 50
	// DefaultMaxListObjects bounds how many authorized objects a single
	// ListObjects pushdown call may accept before signaling truncation.
	DefaultMaxListObjects = 100_000
)

const (
	TypeUser          = "user"
	TypeGroup         = "group"
	TypeOrganization  = "organization"
	TypeKnowledgeBase = "knowledge_base"
	TypeFolder        = "folder"
	TypeFolderD2      = "folder_d2"
	TypeFolderD3      = "folder_d3"
	TypeFolderD4      = "folder_d4"
	TypeFolderD5      = "folder_d5"
	TypeFolderD6      = "folder_d6"
	TypeFolderD7      = "folder_d7"
	TypeFolderD8      = "folder_d8"
	TypeDocument      = "document"
	TypeEntity        = "entity"
	TypeClaim         = "claim"

	// MaxFolderDepth is the maximum supported directory nesting depth under
	// sources/ in the acyclic stratified OpenFGA 1.1 folder DAG.
	MaxFolderDepth = protocol.MaxFolderDepth
)

var folderTypesByDepth = [MaxFolderDepth]string{
	TypeFolder,
	TypeFolderD2,
	TypeFolderD3,
	TypeFolderD4,
	TypeFolderD5,
	TypeFolderD6,
	TypeFolderD7,
	TypeFolderD8,
}

// FolderTypeForDepth returns the acyclic OpenFGA folder object type for a
// 1-indexed directory depth under sources/ (1 -> "folder", 2..8 -> "folder_d2".."folder_d8").
func FolderTypeForDepth(depth int) (string, error) {
	if depth < 1 || depth > MaxFolderDepth {
		return "", fmt.Errorf("%w: folder nesting depth %d exceeds max supported depth %d", ErrInvalidRequest, depth, MaxFolderDepth)
	}
	return folderTypesByDepth[depth-1], nil
}

// IsFolderType reports whether typeName is one of the stratified folder types
// and returns its 1-indexed depth.
func IsFolderType(typeName string) (int, bool) {
	for i, ft := range folderTypesByDepth {
		if typeName == ft {
			return i + 1, true
		}
	}
	return 0, false
}

const (
	RelationAdmin          = "admin"
	RelationMember         = "member"
	RelationOrganization   = "organization"
	RelationParent         = "parent"
	RelationSourceDocument = "source_document"
	RelationSubject        = "subject"
	RelationObject         = "object"
	RelationManager        = "manager"
	RelationViewer         = "viewer"
	RelationEditor         = "editor"
	RelationRestricted     = "restricted"
	RelationCanManage      = "can_manage"
	RelationCanView        = protocol.EvidenceReadRelation
	RelationCanEdit        = "can_edit"
)

var (
	ErrInvalidRequest     = errors.New("invalid authorization request")
	ErrModelMismatch      = errors.New("authorization model mismatch")
	ErrTimeout            = errors.New("authorization request timed out")
	ErrUnavailable        = errors.New("authorization service unavailable")
	ErrUnsupported        = errors.New("authorization capability unsupported")
	ErrMalformedResponse  = errors.New("malformed authorization response")
	ErrIncompleteResponse = errors.New("incomplete authorization response")
)

var (
	ulidPattern        = regexp.MustCompile(`^[0-7][0-9A-HJKMNP-TV-Z]{25}$`)
	typePattern        = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	relationPattern    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	correlationPattern = regexp.MustCompile(`^[A-Za-z0-9-]{1,36}$`)
)

type Consistency string

const (
	ConsistencyMinimizeLatency   Consistency = "minimize_latency"
	ConsistencyHigherConsistency Consistency = "higher_consistency"
)

func (c Consistency) validate(allowEmpty bool) error {
	if allowEmpty && c == "" {
		return nil
	}
	switch c {
	case ConsistencyMinimizeLatency, ConsistencyHigherConsistency:
		return nil
	default:
		return fmt.Errorf("%w: unsupported consistency %q", ErrInvalidRequest, c)
	}
}

type CheckRequest struct {
	User                 string
	Relation             string
	Object               string
	AuthorizationModelID string
	Consistency          Consistency
}

func (r CheckRequest) Validate() error {
	if err := validateModelID(r.AuthorizationModelID); err != nil {
		return err
	}
	if err := validatePrincipal("user", r.User); err != nil {
		return err
	}
	if err := validateRelation(r.Relation); err != nil {
		return err
	}
	if err := validateObject("object", r.Object); err != nil {
		return err
	}
	return r.Consistency.validate(true)
}

type BatchCheckItem struct {
	CorrelationID string
	User          string
	Relation      string
	Object        string
}

type BatchCheckRequest struct {
	AuthorizationModelID string
	Consistency          Consistency
	Checks               []BatchCheckItem
}

func (r BatchCheckRequest) Validate() error {
	if err := validateModelID(r.AuthorizationModelID); err != nil {
		return err
	}
	if err := r.Consistency.validate(true); err != nil {
		return err
	}
	if err := validateBatchSize(len(r.Checks)); err != nil {
		return err
	}
	seen := make(map[string]struct{}, len(r.Checks))
	for index, check := range r.Checks {
		if err := validateCorrelationID(check.CorrelationID); err != nil {
			return fmt.Errorf("check %d: %w", index, err)
		}
		if _, ok := seen[check.CorrelationID]; ok {
			return fmt.Errorf("%w: duplicate correlation_id %q", ErrInvalidRequest, check.CorrelationID)
		}
		seen[check.CorrelationID] = struct{}{}
		if err := validatePrincipal("user", check.User); err != nil {
			return fmt.Errorf("check %q: %w", check.CorrelationID, err)
		}
		if err := validateRelation(check.Relation); err != nil {
			return fmt.Errorf("check %q: %w", check.CorrelationID, err)
		}
		if err := validateObject("object", check.Object); err != nil {
			return fmt.Errorf("check %q: %w", check.CorrelationID, err)
		}
	}
	return nil
}

func validateCorrelationID(value string) error {
	if !correlationPattern.MatchString(value) {
		return fmt.Errorf("%w: correlation_id must contain only letters, numbers, or hyphens and be at most 36 characters", ErrInvalidRequest)
	}
	return nil
}

func validateBatchSize(size int) error {
	if size == 0 {
		return fmt.Errorf("%w: batch must contain at least one check", ErrInvalidRequest)
	}
	if size > MaxBatchChecks {
		return fmt.Errorf("%w: batch cannot contain more than %d checks", ErrInvalidRequest, MaxBatchChecks)
	}
	return nil
}

type Decision struct {
	CorrelationID        string
	Allowed              bool
	AuthorizationModelID string
}

type ListObjectsRequest struct {
	User                 string
	Relation             string
	Type                 string
	AuthorizationModelID string
	Consistency          Consistency
	MaxObjects           int
}

func (r ListObjectsRequest) Validate() error {
	if err := validateModelID(r.AuthorizationModelID); err != nil {
		return err
	}
	if err := validatePrincipal("user", r.User); err != nil {
		return err
	}
	if err := validateRelation(r.Relation); err != nil {
		return err
	}
	if err := validateObjectType(r.Type); err != nil {
		return err
	}
	if r.MaxObjects < 0 || r.MaxObjects > DefaultMaxListObjects {
		return fmt.Errorf("%w: max_objects must be between 0 and %d", ErrInvalidRequest, DefaultMaxListObjects)
	}
	return r.Consistency.validate(true)
}

func (r ListObjectsRequest) effectiveMaxObjects() int {
	if r.MaxObjects <= 0 {
		return DefaultMaxListObjects
	}
	return r.MaxObjects
}

type ListObjectsResult struct {
	Objects              []string
	AuthorizationModelID string
	Truncated            bool
}

type ObjectLister interface {
	ListObjects(context.Context, ListObjectsRequest) (ListObjectsResult, error)
}

type Checker interface {
	Check(context.Context, CheckRequest) (Decision, error)
}

type BatchChecker interface {
	BatchCheck(context.Context, BatchCheckRequest) ([]Decision, error)
}

type Authorizer interface {
	Checker
	BatchChecker
}

func deniedDecision(modelID, correlationID string) Decision {
	return Decision{
		CorrelationID:        correlationID,
		Allowed:              false,
		AuthorizationModelID: modelID,
	}
}

func deniedBatch(request BatchCheckRequest) []Decision {
	decisions := make([]Decision, len(request.Checks))
	for index, check := range request.Checks {
		decisions[index] = deniedDecision(request.AuthorizationModelID, check.CorrelationID)
	}
	return decisions
}

func contextFailure(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %v", ErrTimeout, err)
	}
	return fmt.Errorf("%w: %v", ErrUnavailable, err)
}

func validateModelID(value string) error {
	if !ulidPattern.MatchString(value) {
		return fmt.Errorf("%w: authorization_model_id must be a canonical ULID", ErrInvalidRequest)
	}
	return nil
}

func validateStoreID(value string) error {
	if !ulidPattern.MatchString(value) {
		return fmt.Errorf("%w: store_id must be a canonical ULID", ErrInvalidRequest)
	}
	return nil
}

func validateRelation(value string) error {
	if !relationPattern.MatchString(value) {
		return fmt.Errorf("%w: relation %q is invalid", ErrInvalidRequest, value)
	}
	return nil
}

func validateObjectType(value string) error {
	if !typePattern.MatchString(value) {
		return fmt.Errorf("%w: object type %q is invalid", ErrInvalidRequest, value)
	}
	return nil
}

func validateObject(name, value string) error {
	ref, err := parseReference(name, value, false)
	if err != nil {
		return err
	}
	if ref.id == "*" {
		return fmt.Errorf("%w: %s cannot be a wildcard", ErrInvalidRequest, name)
	}
	return nil
}

func validateSubject(name, value string) error {
	_, err := parseReference(name, value, true)
	return err
}

// ValidateConcreteUserID validates an opaque user ID before it is prefixed for
// an OpenFGA check request.
func ValidateConcreteUserID(value string) error {
	return validatePrincipal("user", TypeUser+":"+value)
}

func validatePrincipal(name, value string) error {
	ref, err := parseReference(name, value, false)
	if err != nil {
		return err
	}
	if ref.typeName != TypeUser || ref.id == "*" {
		return fmt.Errorf("%w: %s must be a concrete %s:<id>", ErrInvalidRequest, name, TypeUser)
	}
	return nil
}

type reference struct {
	typeName string
	id       string
	relation string
}

func parseReference(name, value string, allowUserset bool) (reference, error) {
	if value == "" || len(value) > 256 {
		return reference{}, fmt.Errorf("%w: %s is empty or too long", ErrInvalidRequest, name)
	}
	base, usersetRelation, hasUserset := strings.Cut(value, "#")
	if hasUserset {
		if !allowUserset || strings.Contains(usersetRelation, "#") {
			return reference{}, fmt.Errorf("%w: %s %q has an invalid userset", ErrInvalidRequest, name, value)
		}
		if err := validateRelation(usersetRelation); err != nil {
			return reference{}, err
		}
	}
	typeName, id, ok := strings.Cut(base, ":")
	if !ok || !typePattern.MatchString(typeName) || id == "" || strings.Contains(id, ":") {
		return reference{}, fmt.Errorf("%w: %s %q must be type:opaque-id", ErrInvalidRequest, name, value)
	}
	for _, r := range id {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '#' {
			return reference{}, fmt.Errorf("%w: %s %q contains invalid characters", ErrInvalidRequest, name, value)
		}
	}
	return reference{typeName: typeName, id: id, relation: usersetRelation}, nil
}

func validateToken(name, value string) error {
	if value == "" || len(value) > 128 {
		return fmt.Errorf("%w: %s is empty or too long", ErrInvalidRequest, name)
	}
	for _, r := range value {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("%w: %s contains whitespace or control characters", ErrInvalidRequest, name)
		}
	}
	return nil
}

// CanonicalFolderObject maps a knowledge base identifier and workspace-relative
// folder path inside sources/ (e.g. "eng" -> "folder:KnoteKB/eng",
// "eng/rfcs" -> "folder_d2:KnoteKB/eng/rfcs") to a deterministic, collision-free
// OpenFGA folder object ID in the acyclic stratified folder DAG.
func CanonicalFolderObject(knowledgeBaseID, rawFolderPath string) (string, error) {
	if err := validateToken("knowledge_base_id", knowledgeBaseID); err != nil {
		return "", err
	}
	if strings.ContainsAny(knowledgeBaseID, "/:#*") {
		return "", fmt.Errorf("%w: knowledge_base_id %q contains invalid folder object characters", ErrInvalidRequest, knowledgeBaseID)
	}
	relDir, err := canonicalFolderRelativeDir(rawFolderPath)
	if err != nil {
		return "", err
	}
	depth := strings.Count(relDir, "/") + 1
	folderType, err := FolderTypeForDepth(depth)
	if err != nil {
		return "", err
	}
	encoded := encodeFolderPath(relDir)
	obj := folderType + ":" + knowledgeBaseID + "/" + encoded
	if len(obj) > 240 {
		sum := sha256.Sum256([]byte(knowledgeBaseID + "\x00" + relDir))
		obj = folderType + ":" + knowledgeBaseID + "/_sha256_" + hex.EncodeToString(sum[:16])
	}
	if err := validateObject("folder_object", obj); err != nil {
		return "", err
	}
	return obj, nil
}

func canonicalFolderRelativeDir(rawFolderPath string) (string, error) {
	normalized, err := protocol.NormalizeQueryPathPrefix(rawFolderPath)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	trimmed := strings.TrimSuffix(normalized, "/")
	if trimmed == "" || trimmed == "sources" {
		return "", fmt.Errorf("%w: folder path must specify a subdirectory under sources/", ErrInvalidRequest)
	}
	relDir := strings.TrimPrefix(trimmed, "sources/")
	if relDir == "" || relDir == trimmed {
		return "", fmt.Errorf("%w: folder path must lie inside sources/", ErrInvalidRequest)
	}
	return relDir, nil
}

func encodeFolderPath(relDir string) string {
	var b strings.Builder
	b.Grow(len(relDir))
	var utf8Buf [utf8.UTFMax]byte
	for _, r := range relDir {
		if r == '%' || r == ':' || r == '#' || r == '*' || unicode.IsSpace(r) || unicode.IsControl(r) {
			n := utf8.EncodeRune(utf8Buf[:], r)
			for i := 0; i < n; i++ {
				fmt.Fprintf(&b, "%%%02X", utf8Buf[i])
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
