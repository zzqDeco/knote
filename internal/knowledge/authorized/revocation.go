package authorized

import (
	"context"
	"errors"
	"sort"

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
	authorization.Consistency = protocol.ConsistencyHigherConsistency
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
