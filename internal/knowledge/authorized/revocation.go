package authorized

import (
	"context"
	"errors"
	"sort"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/protocol"
)

var (
	// ErrProtectedContentUnavailable is the generic fail-closed replay/cache error.
	ErrProtectedContentUnavailable = errors.New("protected content is unavailable")
	// ErrCitationUnavailable is the generic fail-closed citation error.
	ErrCitationUnavailable = errors.New("citation is unavailable")
	// ErrRevocationUnavailable is the generic revocation application error.
	ErrRevocationUnavailable = errors.New("revocation could not be applied")
)

// ClassifyQueryFailure classifies an error returned by RetrieveEvidence into a
// closed-cardinality server-side operational reason, distinguishing genuine
// backend/timeout/budget failures (isBackendError=true) from normal empty-match
// or policy-denial outcomes (isBackendError=false) without leaking content.
func ClassifyQueryFailure(res EvidenceResult, err error) (reason string, isBackendError bool) {
	if err == nil {
		return "", false
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, authz.ErrTimeout):
		return "timeout", true
	case errors.Is(err, context.Canceled):
		return "canceled", true
	case errors.Is(err, errTraversalBudgetExceeded):
		return "budget_exceeded", true
	case errors.Is(err, authz.ErrUnavailable):
		return "authz_unavailable", true
	case res.Traversal != nil && res.Traversal.BatchCheckFailureCount > 0 && !res.Traversal.policyDenied:
		return "authz_unavailable", true
	case errors.Is(err, errNoEvidence),
		errors.Is(err, ErrProtectedContentUnavailable),
		errors.Is(err, ErrCitationUnavailable):
		return "", false
	default:
		return "unavailable", true
	}
}

func evidenceResourceIDs(
	handles []protocol.ResourceHandle,
	boundaries map[protocol.ResourceID]protocol.ResourceHandle,
) []protocol.ResourceID {
	seen := make(map[protocol.ResourceID]struct{}, len(handles)*2)
	for _, handle := range handles {
		seen[handle.ResourceID] = struct{}{}
		if boundary, ok := boundaries[handle.ResourceID]; ok {
			seen[boundary.ResourceID] = struct{}{}
		}
	}
	result := make([]protocol.ResourceID, 0, len(seen))
	for resourceID := range seen {
		result = append(result, resourceID)
	}
	sort.Slice(result, func(i, j int) bool { return result[i] < result[j] })
	return result
}

func (s *Service) checkLiveObjects(
	ctx context.Context,
	authorization protocol.AuthorizationContext,
	stage string,
	resources []protocol.ResourceHandle,
) (map[string]objectCheck, error) {
	if ctx == nil {
		return nil, ErrProtectedContentUnavailable
	}
	if !s.preserveRequestConsistencyOnLiveGates {
		authorization.Consistency = protocol.ConsistencyHigherConsistency
	}
	return s.checkObjects(ctx, authorization, stage, resources)
}

func (s *Service) checkLiveEvidence(
	ctx context.Context,
	authorization protocol.AuthorizationContext,
	stage string,
	items []protocol.EvidenceItem,
) (checkedEvidence, error) {
	handles, boundaries, projection, err := collectEvidenceHandles(authorization, items)
	if err != nil {
		return checkedEvidence{}, err
	}
	objects, err := s.checkLiveObjects(ctx, authorization, stage, handles)
	if err != nil {
		return checkedEvidence{}, err
	}
	for _, resource := range handles {
		if !objects[resource.AuthorizationID].allowed {
			return checkedEvidence{}, ErrProtectedContentUnavailable
		}
	}
	return checkedEvidence{
		handles: handles, boundaries: boundaries, projection: projection, objects: objects,
	}, nil
}
