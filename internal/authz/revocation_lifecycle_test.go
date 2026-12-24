package authz

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/zzqDeco/knote/internal/protocol"
)

func TestEpochRevocationLifecycleBlocksBeforeInvalidationCompletes(t *testing.T) {
	resourceID := testClaimResourceID(t, "concurrent")
	entered := make(chan struct{})
	release := make(chan struct{})
	lifecycle, err := NewEpochRevocationLifecycle(ResourceInvalidatorFunc(func(ctx context.Context, request InvalidationRequest) error {
		if err := request.Validate(); err != nil {
			return err
		}
		close(entered)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}))
	if err != nil {
		t.Fatal(err)
	}
	base := testAuthorizationRevision(1)
	target := testAuthorizationRevision(2)
	transition := RevocationTransition{
		BaseRevision: base, TargetRevision: target,
		GrantedResourceIDs: []protocol.ResourceID{resourceID},
	}
	result := make(chan error, 1)
	go func() {
		result <- lifecycle.Prepare(context.Background(), transition)
	}()
	<-entered
	allowed, err := lifecycle.Allows(base, resourceID)
	if err != nil {
		t.Fatal(err)
	}
	if allowed {
		t.Fatal("resource was readable while stale evidence invalidation was in flight")
	}
	close(release)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if err := lifecycle.Commit(context.Background(), transition); err != nil {
		t.Fatal(err)
	}
	allowed, err = lifecycle.Allows(base, resourceID)
	if err != nil {
		t.Fatal(err)
	}
	if allowed {
		t.Fatal("base revision became readable after target grant commit")
	}
	allowed, err = lifecycle.Allows(target, resourceID)
	if err != nil {
		t.Fatal(err)
	}
	if !allowed {
		t.Fatal("target revision did not activate committed grant")
	}
}

func TestEpochRevocationLifecycleRegrantRequiresNewerEpoch(t *testing.T) {
	resourceID := testClaimResourceID(t, "regrant")
	lifecycle, err := NewEpochRevocationLifecycle(ResourceInvalidatorFunc(func(_ context.Context, request InvalidationRequest) error {
		return request.Validate()
	}))
	if err != nil {
		t.Fatal(err)
	}
	base := testAuthorizationRevision(1)
	revoked := testAuthorizationRevision(2)
	revocation := RevocationTransition{
		BaseRevision: base, TargetRevision: revoked,
		RetiredResourceIDs: []protocol.ResourceID{resourceID},
	}
	if err := lifecycle.Prepare(context.Background(), revocation); err != nil {
		t.Fatal(err)
	}
	if err := lifecycle.Commit(context.Background(), revocation); err != nil {
		t.Fatal(err)
	}
	allowed, err := lifecycle.Allows(revoked, resourceID)
	if err != nil {
		t.Fatal(err)
	}
	if allowed {
		t.Fatal("revoked resource remained readable")
	}

	staleRegrant := RevocationTransition{
		BaseRevision: base, TargetRevision: revoked,
		GrantedResourceIDs: []protocol.ResourceID{resourceID},
	}
	if err := lifecycle.Prepare(context.Background(), staleRegrant); !errors.Is(err, ErrRegrantRevision) {
		t.Fatalf("same-epoch regrant error = %v", err)
	}

	regranted := testAuthorizationRevision(3)
	regrant := RevocationTransition{
		BaseRevision: revoked, TargetRevision: regranted,
		GrantedResourceIDs: []protocol.ResourceID{resourceID},
	}
	if err := lifecycle.Prepare(context.Background(), regrant); err != nil {
		t.Fatal(err)
	}
	if err := lifecycle.Commit(context.Background(), regrant); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		revision AuthorizationRevision
		want     bool
	}{
		{revision: revoked, want: false},
		{revision: regranted, want: true},
	} {
		allowed, err := lifecycle.Allows(test.revision, resourceID)
		if err != nil {
			t.Fatal(err)
		}
		if allowed != test.want {
			t.Fatalf("Allows(epoch=%d) = %t, want %t", test.revision.Epoch, allowed, test.want)
		}
	}
}

func TestEpochRevocationLifecycleConcurrentReads(t *testing.T) {
	resourceID := testClaimResourceID(t, "race")
	lifecycle, err := NewEpochRevocationLifecycle(ResourceInvalidatorFunc(func(_ context.Context, request InvalidationRequest) error {
		return request.Validate()
	}))
	if err != nil {
		t.Fatal(err)
	}
	base := testAuthorizationRevision(1)
	target := testAuthorizationRevision(2)
	transition := RevocationTransition{
		BaseRevision: base, TargetRevision: target,
		RetiredResourceIDs: []protocol.ResourceID{resourceID},
		GrantedResourceIDs: []protocol.ResourceID{resourceID},
	}

	start := make(chan struct{})
	var readers sync.WaitGroup
	for index := 0; index < 16; index++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			<-start
			for attempt := 0; attempt < 500; attempt++ {
				if _, err := lifecycle.Allows(base, resourceID); err != nil {
					t.Errorf("base read: %v", err)
					return
				}
				if _, err := lifecycle.Allows(target, resourceID); err != nil {
					t.Errorf("target read: %v", err)
					return
				}
			}
		}()
	}
	close(start)
	if err := lifecycle.Prepare(context.Background(), transition); err != nil {
		t.Fatal(err)
	}
	if err := lifecycle.Commit(context.Background(), transition); err != nil {
		t.Fatal(err)
	}
	readers.Wait()
	allowed, err := lifecycle.Allows(target, resourceID)
	if err != nil {
		t.Fatal(err)
	}
	if !allowed {
		t.Fatal("target revision was not readable after concurrent transition")
	}
}

func TestEpochRevocationLifecycleCompensateRestoresRetiredAndKeepsGrantsClosed(t *testing.T) {
	retiredID := testClaimResourceID(t, "retired")
	modifiedID := testClaimResourceID(t, "modified")
	grantedID := testClaimResourceID(t, "granted")

	var invalidations []InvalidationRequest
	lifecycle, err := NewEpochRevocationLifecycle(ResourceInvalidatorFunc(func(_ context.Context, request InvalidationRequest) error {
		invalidations = append(invalidations, request)
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}

	rev0 := testAuthorizationRevision(1)
	rev1 := testAuthorizationRevision(2)
	rev2 := testAuthorizationRevision(3)

	// First commit establishes rev1 for retiredID and modifiedID.
	seedTransition := RevocationTransition{
		BaseRevision:       rev0,
		TargetRevision:     rev1,
		GrantedResourceIDs: canonicalResourceIDUnion([]protocol.ResourceID{modifiedID, retiredID}),
	}
	if err := lifecycle.Prepare(context.Background(), seedTransition); err != nil {
		t.Fatalf("seed Prepare: %v", err)
	}
	if err := lifecycle.Commit(context.Background(), seedTransition); err != nil {
		t.Fatalf("seed Commit: %v", err)
	}
	for _, id := range []protocol.ResourceID{retiredID, modifiedID} {
		allowed, err := lifecycle.Allows(rev1, id)
		if err != nil || !allowed {
			t.Fatalf("Allows(rev1, %s) = (%t, %v), want (true, nil)", id, allowed, err)
		}
	}

	// Prepare rev1 -> rev2 retiring retiredID, modifying modifiedID (both retired + granted), and granting grantedID.
	failedTransition := RevocationTransition{
		BaseRevision:       rev1,
		TargetRevision:     rev2,
		RetiredResourceIDs: canonicalResourceIDUnion([]protocol.ResourceID{modifiedID, retiredID}),
		GrantedResourceIDs: canonicalResourceIDUnion([]protocol.ResourceID{grantedID, modifiedID}),
	}
	if err := lifecycle.Prepare(context.Background(), failedTransition); err != nil {
		t.Fatalf("Prepare(rev2): %v", err)
	}
	// While prepared, all touched resources are blocked at rev1.
	for _, id := range []protocol.ResourceID{retiredID, modifiedID, grantedID} {
		allowed, err := lifecycle.Allows(rev1, id)
		if err != nil || allowed {
			t.Fatalf("Allows(rev1, %s) during Prepare = (%t, %v), want (false, nil)", id, allowed, err)
		}
	}

	// Compensate after Prepare (simulating Commit failure after tuple compensation).
	if err := lifecycle.Compensate(context.Background(), failedTransition); err != nil {
		t.Fatalf("Compensate after Prepare: %v", err)
	}
	// Retired and modified resources must be restored to their rev1 readable state (no unbounded over-revocation).
	for _, id := range []protocol.ResourceID{retiredID, modifiedID} {
		allowed, err := lifecycle.Allows(rev1, id)
		if err != nil || !allowed {
			t.Fatalf("Allows(rev1, %s) after Compensate = (%t, %v), want (true, nil)", id, allowed, err)
		}
	}
	// Purely granted resource must remain fail-closed at both rev1 and rev2.
	for _, rev := range []AuthorizationRevision{rev1, rev2} {
		allowed, err := lifecycle.Allows(rev, grantedID)
		if err != nil || allowed {
			t.Fatalf("Allows(epoch=%d, grantedID) after Compensate = (%t, %v), want (false, nil)", rev.Epoch, allowed, err)
		}
	}

	// Simulate Commit succeeding and Publish failing, then Compensate after Commit.
	if err := lifecycle.Prepare(context.Background(), failedTransition); err != nil {
		t.Fatalf("retry Prepare(rev2): %v", err)
	}
	if err := lifecycle.Commit(context.Background(), failedTransition); err != nil {
		t.Fatalf("retry Commit(rev2): %v", err)
	}
	if err := lifecycle.Compensate(context.Background(), failedTransition); err != nil {
		t.Fatalf("Compensate after Commit: %v", err)
	}
	for _, id := range []protocol.ResourceID{retiredID, modifiedID} {
		allowed, err := lifecycle.Allows(rev1, id)
		if err != nil || !allowed {
			t.Fatalf("Allows(rev1, %s) after post-Commit Compensate = (%t, %v), want (true, nil)", id, allowed, err)
		}
	}
	for _, rev := range []AuthorizationRevision{rev1, rev2} {
		allowed, err := lifecycle.Allows(rev, grantedID)
		if err != nil || allowed {
			t.Fatalf("Allows(epoch=%d, grantedID) after post-Commit Compensate = (%t, %v), want (false, nil)", rev.Epoch, allowed, err)
		}
	}

	// Subsequent clean retry converges to rev2.
	if err := lifecycle.Prepare(context.Background(), failedTransition); err != nil {
		t.Fatalf("final Prepare(rev2): %v", err)
	}
	if err := lifecycle.Commit(context.Background(), failedTransition); err != nil {
		t.Fatalf("final Commit(rev2): %v", err)
	}
	if allowed, err := lifecycle.Allows(rev2, retiredID); err != nil || allowed {
		t.Fatalf("Allows(rev2, retiredID) = (%t, %v), want (false, nil)", allowed, err)
	}
	for _, id := range []protocol.ResourceID{modifiedID, grantedID} {
		allowed, err := lifecycle.Allows(rev2, id)
		if err != nil || !allowed {
			t.Fatalf("Allows(rev2, %s) = (%t, %v), want (true, nil)", id, allowed, err)
		}
	}
	if len(invalidations) == 0 {
		t.Fatal("expected invalidations to be recorded")
	}
}
