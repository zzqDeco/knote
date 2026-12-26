package authorized_test

import (
	"context"
	"errors"
	"testing"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/controlstore"
	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/objectstore"
)

func TestPermissionManagerDelegatedGovernanceAntiLockoutAndAntiOracle(t *testing.T) {
	ctx := context.Background()
	const (
		storeID = "01GAHCE4YVKPQEKZQHT2R89MQS"
		modelID = "01GAHCE4YVKPQEKZQHT2R89MQV"
	)
	scope := controlstore.Scope{
		TenantID:        "tenant-perm",
		KnowledgeBaseID: "KnoteKB",
		OrganizationID:  "acme",
	}

	objects, err := objectstore.NewLocalStore(objectstore.LocalConfig{RootDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	control := controlstore.NewMemoryStore()
	fga, err := authz.NewLocalAuthorizer(modelID, nil)
	if err != nil {
		t.Fatal(err)
	}

	drain := func(t *testing.T) {
		t.Helper()
		for {
			n, err := controlstore.DrainFGAOutbox(ctx, control, storeID, modelID, fga, 128)
			if err != nil {
				t.Fatalf("DrainFGAOutbox: %v", err)
			}
			if n == 0 {
				break
			}
		}
	}

	if _, err := control.EnsureKnowledgeBase(ctx, scope); err != nil {
		t.Fatal(err)
	}
	orgObj := authz.TypeOrganization + ":" + scope.OrganizationID
	if _, _, err := control.ApplyACLMutation(ctx, controlstore.ACLMutationRequest{
		Scope: scope,
		Actor: "bootstrap",
		Writes: []controlstore.ACLGrant{
			{ObjectRef: orgObj, Relation: authz.RelationAdmin, SubjectRef: "user:root"},
			{ObjectRef: orgObj, Relation: authz.RelationMember, SubjectRef: "user:root"},
		},
		PreventEmptyOrgAdmin: true,
	}); err != nil {
		t.Fatal(err)
	}
	drain(t)

	pm, err := authorized.NewPermissionManager(authorized.PermissionManagerOptions{
		Control:              control,
		Authorizer:           fga,
		TupleWriter:          fga,
		Scope:                scope,
		StoreID:              storeID,
		AuthorizationModelID: modelID,
	})
	if err != nil {
		t.Fatal(err)
	}
	dm, err := authorized.NewDocumentManager(authorized.DocumentManagerOptions{
		Control:              control,
		Objects:              objects,
		Authorizer:           fga,
		TupleWriter:          fga,
		Scope:                scope,
		StoreID:              storeID,
		AuthorizationModelID: modelID,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Org admin root bootstraps group:eng and delegates group:eng#manager to alice.
	resGrp, err := pm.UpdatePermissions(ctx, "root", authorized.UpdatePermissionsRequest{
		TargetType: authorized.PermissionTargetGroup,
		Target:     "eng",
		Grants: []authorized.PermissionGrantInput{
			{Relation: authz.RelationManager, Subject: "user:alice"},
			{Relation: authz.RelationMember, Subject: "user:alice"},
		},
	})
	if err != nil || resGrp.ObjectRef != "group:eng" || len(resGrp.Grants) != 2 {
		t.Fatalf("root bootstrap group:eng = (%+v, %v)", resGrp, err)
	}

	// 2. Non-admin alice can now manage group:eng (add bob), but CANNOT manage group:hr!
	if _, err := pm.UpdatePermissions(ctx, "alice", authorized.UpdatePermissionsRequest{
		TargetType: authorized.PermissionTargetGroup,
		Target:     "eng",
		Grants:     []authorized.PermissionGrantInput{{Relation: authz.RelationMember, Subject: "user:bob"}},
	}); err != nil {
		t.Fatalf("alice manage group:eng failed: %v", err)
	}
	if _, err := pm.UpdatePermissions(ctx, "alice", authorized.UpdatePermissionsRequest{
		TargetType: authorized.PermissionTargetGroup,
		Target:     "hr",
		Grants:     []authorized.PermissionGrantInput{{Relation: authz.RelationMember, Subject: "user:bob"}},
	}); !errors.Is(err, authorized.ErrProtectedContentUnavailable) {
		t.Fatalf("alice manage group:hr err = %v, want ErrProtectedContentUnavailable", err)
	}

	// 3. Root adds group:eng#member as org member and delegates folder eng#manager to alice.
	if _, err := pm.UpdatePermissions(ctx, "root", authorized.UpdatePermissionsRequest{
		TargetType: authorized.PermissionTargetOrganization,
		Grants:     []authorized.PermissionGrantInput{{Relation: authz.RelationMember, Subject: "group:eng#member"}},
	}); err != nil {
		t.Fatalf("root org member grant: %v", err)
	}
	if _, err := pm.UpdatePermissions(ctx, "root", authorized.UpdatePermissionsRequest{
		TargetType: authorized.PermissionTargetFolder,
		Target:     "eng",
		Grants: []authorized.PermissionGrantInput{
			{Relation: authz.RelationManager, Subject: "user:alice"},
			{Relation: authz.RelationViewer, Subject: "group:eng#member"},
		},
	}); err != nil {
		t.Fatalf("root delegate folder eng#manager to alice: %v", err)
	}

	// 4. Delegated folder manager alice pre-creates & restricts eng/secret (without being org admin!).
	secRes, err := pm.UpdatePermissions(ctx, "alice", authorized.UpdatePermissionsRequest{
		TargetType: authorized.PermissionTargetFolder,
		Target:     "eng/secret",
		Grants: []authorized.PermissionGrantInput{
			{Relation: authz.RelationRestricted, Subject: "user:*"},
			{Relation: authz.RelationViewer, Subject: "user:alice"},
		},
	})
	if err != nil || !secRes.Restricted || len(secRes.Grants) != 2 {
		t.Fatalf("alice restrict eng/secret = (%+v, %v)", secRes, err)
	}

	// Alice creates eng/secret/plan.md; alice & root can read, bob (only eng viewer) CANNOT.
	if _, err := dm.PutDocument(ctx, "alice", authorized.PutDocumentRequest{
		Path:    "eng/secret/plan.md",
		Content: "# Secret Plan\n\nTOP_SECRET_ALPHA.\n",
	}); err != nil {
		t.Fatalf("alice create eng/secret/plan.md: %v", err)
	}
	if _, err := dm.ReadDocument(ctx, "bob", authorized.ReadDocumentRequest{Path: "eng/secret/plan.md"}); !errors.Is(err, authorized.ErrProtectedContentUnavailable) {
		t.Fatalf("bob should be denied on restricted eng/secret/plan.md: %v", err)
	}
	if _, err := dm.ReadDocument(ctx, "root", authorized.ReadDocumentRequest{Path: "eng/secret/plan.md"}); err != nil {
		t.Fatalf("root (org admin inherited_manager) should read eng/secret/plan.md: %v", err)
	}

	// Alice grants bob direct viewer on eng/secret/plan.md -> bob can now read!
	docPerm, err := pm.UpdatePermissions(ctx, "alice", authorized.UpdatePermissionsRequest{
		TargetType: authorized.PermissionTargetDocument,
		Target:     "eng/secret/plan.md",
		Grants:     []authorized.PermissionGrantInput{{Relation: authz.RelationViewer, Subject: "user:bob"}},
	})
	if err != nil || len(docPerm.Grants) != 1 {
		t.Fatalf("alice grant bob on doc = (%+v, %v)", docPerm, err)
	}
	if _, err := dm.ReadDocument(ctx, "bob", authorized.ReadDocumentRequest{Path: "eng/secret/plan.md"}); err != nil {
		t.Fatalf("bob should read after direct grant: %v", err)
	}

	// 5. Anti-oracle: bob cannot inspect or modify permissions on existing or missing docs/folders.
	if _, err := pm.GetPermissions(ctx, "bob", authorized.GetPermissionsRequest{
		TargetType: authorized.PermissionTargetDocument,
		Target:     "eng/secret/plan.md",
	}); !errors.Is(err, authorized.ErrProtectedContentUnavailable) {
		t.Fatalf("bob GetPermissions doc err = %v, want ErrProtectedContentUnavailable", err)
	}
	if _, err := pm.GetPermissions(ctx, "bob", authorized.GetPermissionsRequest{
		TargetType: authorized.PermissionTargetDocument,
		Target:     "eng/secret/missing.md",
	}); !errors.Is(err, authorized.ErrProtectedContentUnavailable) {
		t.Fatalf("bob GetPermissions missing doc err = %v, want ErrProtectedContentUnavailable", err)
	}

	// 6. Anti-lockout:
	//    - Unauthorized bob trying to remove root gets ErrProtectedContentUnavailable (anti-oracle, NOT ErrLastOrganizationAdmin!).
	//    - Authorized root trying to remove themselves as last org admin gets ErrLastOrganizationAdmin!
	if _, err := pm.UpdatePermissions(ctx, "bob", authorized.UpdatePermissionsRequest{
		TargetType: authorized.PermissionTargetOrganization,
		Revokes:    []authorized.PermissionGrantInput{{Relation: authz.RelationAdmin, Subject: "user:root"}},
	}); !errors.Is(err, authorized.ErrProtectedContentUnavailable) {
		t.Fatalf("bob revoke root err = %v, want ErrProtectedContentUnavailable", err)
	}
	if _, err := pm.UpdatePermissions(ctx, "root", authorized.UpdatePermissionsRequest{
		TargetType: authorized.PermissionTargetOrganization,
		Revokes:    []authorized.PermissionGrantInput{{Relation: authz.RelationAdmin, Subject: "user:root"}},
	}); !errors.Is(err, authorized.ErrLastOrganizationAdmin) {
		t.Fatalf("root revoke last org admin err = %v, want ErrLastOrganizationAdmin", err)
	}

	// 7. Strict schema validation rejects invalid relations/subjects before outbox.
	for _, bad := range []authorized.UpdatePermissionsRequest{
		{
			TargetType: authorized.PermissionTargetGroup,
			Target:     "eng",
			Grants:     []authorized.PermissionGrantInput{{Relation: authz.RelationMember, Subject: "group:other#member"}},
		},
		{
			TargetType: authorized.PermissionTargetFolder,
			Target:     "eng",
			Grants:     []authorized.PermissionGrantInput{{Relation: authz.RelationRestricted, Subject: "user:bob"}},
		},
		{
			TargetType: authorized.PermissionTargetKnowledgeBase,
			Grants:     []authorized.PermissionGrantInput{{Relation: authz.RelationRestricted, Subject: "user:*"}},
		},
		{
			TargetType: authorized.PermissionTargetOrganization,
			Grants:     []authorized.PermissionGrantInput{{Relation: authz.RelationAdmin, Subject: "user:alice"}},
			Revokes:    []authorized.PermissionGrantInput{{Relation: authz.RelationAdmin, Subject: "user:alice"}},
		},
	} {
		if _, err := pm.UpdatePermissions(ctx, "root", bad); !errors.Is(err, authorized.ErrPermissionInvalidInput) {
			t.Fatalf("bad request %+v err = %v, want ErrPermissionInvalidInput", bad, err)
		}
	}

	// 8. ReadOnly PermissionManager allows GetPermissions and blocks UpdatePermissions.
	roPM, err := authorized.NewPermissionManager(authorized.PermissionManagerOptions{
		Control:              control,
		Authorizer:           fga,
		Scope:                scope,
		AuthorizationModelID: modelID,
		ReadOnly:             true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := roPM.GetPermissions(ctx, "root", authorized.GetPermissionsRequest{
		TargetType: authorized.PermissionTargetOrganization,
	}); err != nil {
		t.Fatalf("roPM GetPermissions failed: %v", err)
	}
	if _, err := roPM.UpdatePermissions(ctx, "root", authorized.UpdatePermissionsRequest{
		TargetType: authorized.PermissionTargetOrganization,
		Grants:     []authorized.PermissionGrantInput{{Relation: authz.RelationAdmin, Subject: "user:alice"}},
	}); !errors.Is(err, authorized.ErrReadOnlyInstance) {
		t.Fatalf("roPM UpdatePermissions err = %v, want ErrReadOnlyInstance", err)
	}
}
