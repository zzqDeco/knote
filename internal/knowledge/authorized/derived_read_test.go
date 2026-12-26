package authorized

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/protocol"
)

func TestServiceReadDerivedArtifactAuthorizesSourcesWithoutArtifactTuple(t *testing.T) {
	fixture := newDerivedReadFixture(t, "alpha body", "beta body")
	loader := newTrackingDerivedLoader(fixture.metadata, fixture.summary)
	artifactChecked := false
	authorizer := &queryTestAuthorizer{decide: func(_ int, request authz.BatchCheckRequest) ([]authz.Decision, error) {
		for _, check := range request.Checks {
			if strings.HasPrefix(check.Object, "artifact:") {
				artifactChecked = true
				return nil, fmt.Errorf("derived artifact is not an OpenFGA type")
			}
		}
		return queryTestDecisions(request, func(authz.BatchCheckItem) bool { return true }), nil
	}}
	service := newDerivedReadService(t, loader, authorizer)

	item, err := service.ReadDerivedArtifact(context.Background(), fixture.authorization, fixture.handle)
	if err != nil {
		t.Fatal(err)
	}
	if artifactChecked {
		t.Fatal("derived artifact handle was sent to BatchCheck")
	}
	if item.Content != fixture.summary.Text || item.Resource != fixture.handle ||
		protocol.NewContentDigest(item.Content) != fixture.handle.ContentDigest {
		t.Fatalf("derived evidence does not match the exact summary: %#v", item)
	}
	if err := validateLoadedItem(fixture.authorization, item); err != nil {
		t.Fatalf("derived evidence item: %v", err)
	}
	if _, _, _, err := collectEvidenceHandles(fixture.authorization, []protocol.EvidenceItem{item}); err != nil {
		t.Fatalf("derived evidence boundaries: %v", err)
	}
	if len(authorizer.calls) != 2 {
		t.Fatalf("source authorization calls = %d, want pre-load and post-load checks", len(authorizer.calls))
	}
	for _, object := range fixture.sourceAuthorizationIDs {
		for call, request := range authorizer.calls {
			if !batchCheckContainsObject(request, object) {
				t.Fatalf("authorization call %d omitted source boundary %s", call, object)
			}
		}
	}
	discoverReads, loadReads := loader.stats()
	if discoverReads != 1 || loadReads != 1 {
		t.Fatalf("loader calls = discover:%d load:%d, want discover:1 load:1", discoverReads, loadReads)
	}
}

func TestServiceReadDerivedArtifactDeniesBeforeBodyRead(t *testing.T) {
	fixture := newDerivedReadFixture(t, "alpha body", "beta body")
	loader := newTrackingDerivedLoader(fixture.metadata, fixture.summary)
	deniedObject := fixture.sourceAuthorizationIDs[0]
	authorizer := &queryTestAuthorizer{decide: func(_ int, request authz.BatchCheckRequest) ([]authz.Decision, error) {
		return queryTestDecisions(request, func(check authz.BatchCheckItem) bool {
			return check.Object != deniedObject
		}), nil
	}}
	service := newDerivedReadService(t, loader, authorizer)

	_, err := service.ReadDerivedArtifact(context.Background(), fixture.authorization, fixture.handle)
	requireProtectedContentUnavailable(t, err)
	_, loadReads := loader.stats()
	if loadReads != 0 {
		t.Fatalf("denied derived read loaded %d body(ies)", loadReads)
	}
}

func TestServiceReadDerivedArtifactAnySupportRequiresEverySourceAuthorization(t *testing.T) {
	fixture := newDerivedReadFixture(t, "alpha body", "beta body")
	meta := cloneDerivedMetadata(fixture.metadata)
	reissueDerivedAnySupport(t, &meta)
	deniedObject := fixture.sourceAuthorizationIDs[0]
	loader := newTrackingDerivedLoader(meta, fixture.summary)
	authorizer := &queryTestAuthorizer{decide: func(_ int, request authz.BatchCheckRequest) ([]authz.Decision, error) {
		return queryTestDecisions(request, func(check authz.BatchCheckItem) bool {
			return check.Object != deniedObject
		}), nil
	}}
	service := newDerivedReadService(t, loader, authorizer)

	_, err := service.ReadDerivedArtifact(context.Background(), fixture.authorization, fixture.handle)
	requireProtectedContentUnavailable(t, err)
	for _, request := range authorizer.calls {
		if !batchCheckContainsObject(request, deniedObject) {
			t.Fatal("any_support authorization omitted the denied alternative")
		}
	}
	_, loadReads := loader.stats()
	if loadReads != 0 {
		t.Fatalf("denied any_support source loaded %d body(ies)", loadReads)
	}
}

func TestServiceReadDerivedArtifactRejectsSourceRevokedAfterBodyRead(t *testing.T) {
	fixture := newDerivedReadFixture(t, "alpha body", "beta body")
	loader := newTrackingDerivedLoader(fixture.metadata, fixture.summary)
	deniedObject := fixture.sourceAuthorizationIDs[0]
	authorizer := &queryTestAuthorizer{decide: func(call int, request authz.BatchCheckRequest) ([]authz.Decision, error) {
		return queryTestDecisions(request, func(check authz.BatchCheckItem) bool {
			return call == 0 || check.Object != deniedObject
		}), nil
	}}
	service := newDerivedReadService(t, loader, authorizer)

	_, err := service.ReadDerivedArtifact(context.Background(), fixture.authorization, fixture.handle)
	requireProtectedContentUnavailable(t, err)
	if len(authorizer.calls) != 2 {
		t.Fatalf("source authorization calls = %d, want pre-load and post-load checks", len(authorizer.calls))
	}
	_, loadReads := loader.stats()
	if loadReads != 1 {
		t.Fatalf("post-load revocation body reads = %d, want 1", loadReads)
	}
}

func TestServiceReadDerivedArtifactUsesHigherConsistencyForBothSourceChecks(t *testing.T) {
	fixture := newDerivedReadFixture(t, "alpha body", "beta body")
	meta := cloneDerivedMetadata(fixture.metadata)
	reissueDerivedSecurity(t, &meta, string(protocol.DerivedArtifactSummary), func(auth *protocol.AuthorizationContext) {
		auth.Consistency = protocol.ConsistencyMinimizeLatency
	})
	authorization := fixture.authorization
	authorization.Consistency = protocol.ConsistencyMinimizeLatency
	loader := newTrackingDerivedLoader(meta, fixture.summary)
	authorizer := &queryTestAuthorizer{}
	service := newDerivedReadService(t, loader, authorizer)

	if _, err := service.ReadDerivedArtifact(context.Background(), authorization, fixture.handle); err != nil {
		t.Fatal(err)
	}
	if len(authorizer.calls) != 2 {
		t.Fatalf("source authorization calls = %d, want 2", len(authorizer.calls))
	}
	for index, request := range authorizer.calls {
		if request.Consistency != authz.ConsistencyHigherConsistency {
			t.Fatalf("authorization call %d consistency = %q, want %q", index, request.Consistency, authz.ConsistencyHigherConsistency)
		}
	}
}

func TestServiceReadDerivedArtifactContextAndHandleDriftAreIndistinguishable(t *testing.T) {
	fixture := newDerivedReadFixture(t, "alpha body", "beta body")
	tests := []struct {
		name       string
		mutateAuth func(*protocol.AuthorizationContext)
		mutate     func(*protocol.ResourceHandle)
	}{
		{name: "principal", mutateAuth: func(auth *protocol.AuthorizationContext) { auth.PrincipalID = "other-principal" }},
		{name: "model", mutateAuth: func(auth *protocol.AuthorizationContext) { auth.AuthorizationModelID = "other-model" }},
		{name: "identity", mutateAuth: func(auth *protocol.AuthorizationContext) { auth.IdentityWatermark = "other-identity" }},
		{name: "ACL", mutateAuth: func(auth *protocol.AuthorizationContext) { auth.ACLWatermark = "acl-other" }},
		{name: "projection", mutate: func(handle *protocol.ResourceHandle) { handle.Versions.Projection = "projection-stale" }},
		{name: "authorization identity", mutate: func(handle *protocol.ResourceHandle) { handle.AuthorizationID = "artifact:stale" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			loader := newTrackingDerivedLoader(fixture.metadata, fixture.summary)
			service := newDerivedReadService(t, loader, &queryTestAuthorizer{})
			authorization := fixture.authorization
			handle := fixture.handle
			if test.mutateAuth != nil {
				test.mutateAuth(&authorization)
			}
			if test.mutate != nil {
				test.mutate(&handle)
			}
			_, err := service.ReadDerivedArtifact(context.Background(), authorization, handle)
			requireProtectedContentUnavailable(t, err)
			_, loadReads := loader.stats()
			if loadReads != 0 {
				t.Fatalf("%s drift loaded %d body(ies)", test.name, loadReads)
			}
		})
	}
}

func TestServiceReadDerivedArtifactRejectsMissingStaleOrMismatchedSecurity(t *testing.T) {
	fixture := newDerivedReadFixture(t, "alpha body", "beta body")
	tests := []struct {
		name   string
		mutate func(*DerivedArtifactMetadata)
	}{
		{name: "missing record", mutate: func(m *DerivedArtifactMetadata) {
			m.SecurityRecord = protocol.DerivedArtifactSecurityRecord{}
		}},
		{name: "stale ACL record", mutate: func(m *DerivedArtifactMetadata) {
			reissueDerivedSecurity(t, m, string(protocol.DerivedArtifactSummary), func(auth *protocol.AuthorizationContext) {
				auth.ACLWatermark = "acl-stale"
			})
		}},
		{name: "stale principal record", mutate: func(m *DerivedArtifactMetadata) {
			reissueDerivedSecurity(t, m, string(protocol.DerivedArtifactSummary), func(auth *protocol.AuthorizationContext) {
				auth.PrincipalID = "retired-principal"
			})
		}},
		{name: "support identity mismatch", mutate: func(m *DerivedArtifactMetadata) {
			record := m.SecurityRecord
			record.Supports = append([]protocol.DerivedArtifactSupportGroup(nil), record.Supports...)
			record.Supports[0].Resources = append([]protocol.DerivedArtifactResourceIdentity(nil), record.Supports[0].Resources...)
			record.Supports[0].Resources[0].ContentDigest = protocol.NewContentDigest("stale support")
			m.SecurityRecord = record
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			meta := cloneDerivedMetadata(fixture.metadata)
			test.mutate(&meta)
			loader := newTrackingDerivedLoader(meta, fixture.summary)
			service := newDerivedReadService(t, loader, &queryTestAuthorizer{})
			_, err := service.ReadDerivedArtifact(context.Background(), fixture.authorization, fixture.handle)
			requireProtectedContentUnavailable(t, err)
			_, loadReads := loader.stats()
			if loadReads != 0 {
				t.Fatalf("invalid security loaded %d body(ies)", loadReads)
			}
		})
	}
}

func TestServiceReadDerivedArtifactRejectsSummaryDigestMismatch(t *testing.T) {
	fixture := newDerivedReadFixture(t, "alpha body", "beta body")
	tampered := fixture.summary
	tampered.Text += " tampered"
	loader := newTrackingDerivedLoader(fixture.metadata, tampered)
	service := newDerivedReadService(t, loader, &queryTestAuthorizer{})

	_, err := service.ReadDerivedArtifact(context.Background(), fixture.authorization, fixture.handle)
	requireProtectedContentUnavailable(t, err)
	_, loadReads := loader.stats()
	if loadReads != 1 {
		t.Fatalf("digest mismatch body reads = %d, want 1", loadReads)
	}
}

func TestServiceReadDerivedArtifactRejectsSummaryEvidenceMismatch(t *testing.T) {
	fixture := newDerivedReadFixture(t, "alpha body", "beta body")
	tampered := fixture.summary
	tampered.EvidenceChunkIDs = tampered.EvidenceChunkIDs[1:]
	loader := newTrackingDerivedLoader(fixture.metadata, tampered)
	service := newDerivedReadService(t, loader, &queryTestAuthorizer{})

	_, err := service.ReadDerivedArtifact(context.Background(), fixture.authorization, fixture.handle)
	requireProtectedContentUnavailable(t, err)
	_, loadReads := loader.stats()
	if loadReads != 1 {
		t.Fatalf("evidence mismatch body reads = %d, want 1", loadReads)
	}
}

func TestServiceReadDerivedArtifactRejectsSummaryIDMismatch(t *testing.T) {
	fixture := newDerivedReadFixture(t, "alpha body", "beta body")
	tampered := fixture.summary
	tampered.SummaryID = string(queryTestOtherID)
	loader := newTrackingDerivedLoader(fixture.metadata, tampered)
	service := newDerivedReadService(t, loader, &queryTestAuthorizer{})

	_, err := service.ReadDerivedArtifact(context.Background(), fixture.authorization, fixture.handle)
	requireProtectedContentUnavailable(t, err)
	_, loadReads := loader.stats()
	if loadReads != 1 {
		t.Fatalf("summary ID mismatch body reads = %d, want 1", loadReads)
	}
}

func TestServiceReadDerivedArtifactRejectsPointerChangeDuringLoad(t *testing.T) {
	fixture := newDerivedReadFixture(t, "alpha body", "beta body")
	loader := newTrackingDerivedLoader(fixture.metadata, fixture.summary)
	loader.loadErr = ErrProtectedContentUnavailable
	service := newDerivedReadService(t, loader, &queryTestAuthorizer{})

	_, err := service.ReadDerivedArtifact(context.Background(), fixture.authorization, fixture.handle)
	requireProtectedContentUnavailable(t, err)
	discoverReads, loadReads := loader.stats()
	if discoverReads != 1 || loadReads != 1 {
		t.Fatalf("pointer-change reads = discover:%d load:%d, want discover:1 load:1", discoverReads, loadReads)
	}
}

func TestDerivedArtifactOutlineAndTableWithoutBodiesFailClosed(t *testing.T) {
	fixture := newDerivedReadFixture(t, "alpha body", "beta body")
	for _, kind := range []protocol.DerivedArtifactKind{
		protocol.DerivedArtifactOutline,
		protocol.DerivedArtifactTable,
	} {
		t.Run(string(kind), func(t *testing.T) {
			meta := cloneDerivedMetadata(fixture.metadata)
			reissueDerivedSecurity(t, &meta, string(kind), nil)
			loader := newTrackingDerivedLoader(meta, fixture.summary)
			service := newDerivedReadService(t, loader, &queryTestAuthorizer{})

			if _, err := loader.LoadDerivedArtifact(context.Background(), meta); err != nil {
				requireProtectedContentUnavailable(t, err)
			} else {
				t.Fatal("body loader accepted an unsupported derived artifact kind")
			}
			if _, err := service.ReadDerivedArtifact(context.Background(), fixture.authorization, fixture.handle); err != nil {
				requireProtectedContentUnavailable(t, err)
			} else {
				t.Fatal("service accepted an unsupported derived artifact kind")
			}
		})
	}
}

type derivedReadFixture struct {
	metadata               DerivedArtifactMetadata
	summary                protocol.Summary
	handle                 protocol.ResourceHandle
	authorization          protocol.AuthorizationContext
	sourceAuthorizationIDs []string
}

func newDerivedReadFixture(t *testing.T, contents ...string) derivedReadFixture {
	t.Helper()
	const (
		tenantID = "tenant-derived"
		kbID     = "kb-derived"
		projVer  = "prj_00000000000000000000000000000001"
		aclVer   = "acl_1"
	)
	authorization := protocol.AuthorizationContext{
		Version:              protocol.SecurityContractVersion,
		TenantID:             tenantID,
		KnowledgeBaseID:      kbID,
		PrincipalID:          "derived-reader",
		SessionID:            "derived-materialization",
		RequestID:            "derived-materialization-request",
		AuthorizationModelID: queryTestAuthModel,
		IdentityWatermark:    "derived-identity-v1",
		ACLWatermark:         aclVer,
		Consistency:          protocol.ConsistencyHigherConsistency,
	}

	var (
		allResources []protocol.ResourceHandle
		chunkIDs     []string
		authObjSet   = make(map[string]struct{})
		depIDs       []protocol.ResourceID
	)
	for i, body := range contents {
		srcKey := fmt.Sprintf("sources/source-%d.md", i)
		docID, err := protocol.NewStableResourceID(tenantID, kbID, protocol.ResourceDocument, srcKey)
		if err != nil {
			t.Fatal(err)
		}
		chunkID, err := protocol.NewStableResourceID(tenantID, kbID, protocol.ResourceChunk, srcKey+"#chunk:0")
		if err != nil {
			t.Fatal(err)
		}
		versions := protocol.ResourceVersions{
			Source: "src_v1", Content: "content_v1", ACL: aclVer,
			Index: projVer, Graph: projVer, Projection: projVer,
		}
		docHandle := protocol.ResourceHandle{
			ResourceID: docID, Type: protocol.ResourceDocument,
			TenantID: tenantID, KnowledgeBaseID: kbID,
			AuthorizationID: "document:" + string(docID), AuthorizationResourceID: docID,
			ContentDigest: protocol.NewContentDigest(body),
			Versions:      versions, ServingState: protocol.ServingActive,
		}
		chunkHandle := protocol.ResourceHandle{
			ResourceID: chunkID, Type: protocol.ResourceChunk,
			TenantID: tenantID, KnowledgeBaseID: kbID,
			AuthorizationID: "document:" + string(docID), AuthorizationResourceID: docID,
			ContentDigest: protocol.NewContentDigest(body),
			Versions:      versions, ServingState: protocol.ServingActive,
		}
		allResources = append(allResources, docHandle, chunkHandle)
		chunkIDs = append(chunkIDs, string(chunkID))
		depIDs = append(depIDs, docID, chunkID)
		authObjSet[docHandle.AuthorizationID] = struct{}{}
	}
	sort.Strings(chunkIDs)
	sort.Slice(depIDs, func(i, j int) bool { return depIDs[i] < depIDs[j] })

	summaryText := "Combined summary of alpha and beta."
	artifactID, err := protocol.NewStableResourceID(tenantID, kbID, protocol.ResourceDerivedArtifact, "summary/combined")
	if err != nil {
		t.Fatal(err)
	}
	summary := protocol.Summary{
		SummaryID:        string(artifactID),
		Text:             summaryText,
		EvidenceChunkIDs: chunkIDs,
	}
	artifactHandle := protocol.ResourceHandle{
		ResourceID: artifactID, Type: protocol.ResourceDerivedArtifact,
		TenantID: tenantID, KnowledgeBaseID: kbID,
		AuthorizationID: "artifact:" + string(artifactID), AuthorizationResourceID: artifactID,
		ContentDigest: protocol.NewContentDigest(summaryText),
		Versions: protocol.ResourceVersions{
			Source: "src_summary", Content: "content_summary", ACL: aclVer,
			Index: projVer, Graph: projVer, Projection: projVer,
		},
		ServingState: protocol.ServingActive,
	}

	sort.Slice(allResources, func(i, j int) bool {
		return allResources[i].ResourceID < allResources[j].ResourceID
	})
	supportIDs := make([]protocol.DerivedArtifactResourceIdentity, len(allResources))
	for i, r := range allResources {
		supportIDs[i] = derivedArtifactIdentity(r)
	}
	record, err := protocol.NewDerivedArtifactSecurityRecord(
		string(protocol.DerivedArtifactSummary),
		protocol.DerivationAllRequired,
		derivedArtifactIdentity(artifactHandle),
		[]protocol.DerivedArtifactSupportGroup{{
			SupportID: "support-all",
			Resources: supportIDs,
			Complete:  true,
		}},
		"derived-domain-v1",
		authorization,
	)
	if err != nil {
		t.Fatal(err)
	}

	meta := DerivedArtifactMetadata{
		Artifact:          artifactHandle,
		SecurityRecord:    record,
		SecurityDomain:    "derived-domain-v1",
		ProjectionVersion: projVer,
		Dependencies:      depIDs,
		Supports: []DerivedArtifactSupportMetadata{{
			SupportID: "support-all",
			Resources: allResources,
			Complete:  true,
		}},
		SelectionDigest: protocol.NewContentDigest(string(artifactID) + ":" + projVer),
	}
	if err := meta.Validate(); err != nil {
		t.Fatal(err)
	}

	sourceAuthIDs := make([]string, 0, len(authObjSet))
	for obj := range authObjSet {
		sourceAuthIDs = append(sourceAuthIDs, obj)
	}
	sort.Strings(sourceAuthIDs)

	return derivedReadFixture{
		metadata:               meta,
		summary:                summary,
		handle:                 artifactHandle,
		authorization:          authorization,
		sourceAuthorizationIDs: sourceAuthIDs,
	}
}

func newDerivedReadService(t *testing.T, loader *trackingDerivedLoader, authorizer authz.BatchChecker) *Service {
	t.Helper()
	service, err := New(Options{Backend: &queryTestKAG{}, Authorizer: authorizer, Loader: loader})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

type trackingDerivedLoader struct {
	mu            sync.Mutex
	metadata      DerivedArtifactMetadata
	summary       protocol.Summary
	discoverCalls int
	loadCalls     int
	loadErr       error
}

func newTrackingDerivedLoader(meta DerivedArtifactMetadata, summary protocol.Summary) *trackingDerivedLoader {
	return &trackingDerivedLoader{
		metadata: cloneDerivedMetadata(meta),
		summary:  summary,
	}
}

func (l *trackingDerivedLoader) Load(context.Context, []protocol.ResourceHandle) ([]protocol.EvidenceItem, error) {
	return nil, ErrProtectedContentUnavailable
}

func (l *trackingDerivedLoader) DiscoverDerivedArtifact(_ context.Context, id protocol.ResourceID) (DerivedArtifactMetadata, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.discoverCalls++
	if id != l.metadata.Artifact.ResourceID {
		return DerivedArtifactMetadata{}, ErrProtectedContentUnavailable
	}
	return cloneDerivedMetadata(l.metadata), nil
}

func (l *trackingDerivedLoader) LoadDerivedArtifact(_ context.Context, meta DerivedArtifactMetadata) (protocol.EvidenceItem, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.loadCalls++
	if l.loadErr != nil {
		return protocol.EvidenceItem{}, l.loadErr
	}
	if meta.SecurityRecord.Kind != string(protocol.DerivedArtifactSummary) {
		return protocol.EvidenceItem{}, ErrProtectedContentUnavailable
	}
	if l.summary.SummaryID != string(meta.Artifact.ResourceID) {
		return protocol.EvidenceItem{}, ErrProtectedContentUnavailable
	}
	if protocol.NewContentDigest(l.summary.Text) != meta.Artifact.ContentDigest {
		return protocol.EvidenceItem{}, ErrProtectedContentUnavailable
	}
	expectedChunks := make([]string, 0)
	seen := make(map[string]struct{})
	for _, s := range meta.Supports {
		for _, r := range s.Resources {
			if r.Type == protocol.ResourceChunk {
				if _, dup := seen[string(r.ResourceID)]; !dup {
					seen[string(r.ResourceID)] = struct{}{}
					expectedChunks = append(expectedChunks, string(r.ResourceID))
				}
			}
		}
	}
	sort.Strings(expectedChunks)
	gotChunks := append([]string(nil), l.summary.EvidenceChunkIDs...)
	sort.Strings(gotChunks)
	if !equalDerivedStrings(expectedChunks, gotChunks) {
		return protocol.EvidenceItem{}, ErrProtectedContentUnavailable
	}
	return derivedArtifactEvidenceItem(meta, l.summary.Text), nil
}

func (l *trackingDerivedLoader) stats() (int, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.discoverCalls, l.loadCalls
}

func cloneDerivedMetadata(in DerivedArtifactMetadata) DerivedArtifactMetadata {
	out := in
	out.Dependencies = append([]protocol.ResourceID(nil), in.Dependencies...)
	out.Supports = make([]DerivedArtifactSupportMetadata, len(in.Supports))
	for i, s := range in.Supports {
		out.Supports[i] = DerivedArtifactSupportMetadata{
			SupportID: s.SupportID,
			Resources: append([]protocol.ResourceHandle(nil), s.Resources...),
			Complete:  s.Complete,
		}
	}
	return out
}

func reissueDerivedSecurity(
	t *testing.T,
	meta *DerivedArtifactMetadata,
	kind string,
	mutate func(*protocol.AuthorizationContext),
) {
	t.Helper()
	current := meta.SecurityRecord
	authorization := authorizationForDerivedRecord(current)
	if mutate != nil {
		mutate(&authorization)
	}
	record, err := protocol.NewDerivedArtifactSecurityRecord(
		kind, current.DerivationMode, current.Artifact, current.Supports,
		current.SecurityDomain, authorization,
	)
	if err != nil {
		t.Fatal(err)
	}
	meta.SecurityRecord = record
}

func reissueDerivedAnySupport(t *testing.T, meta *DerivedArtifactMetadata) {
	t.Helper()
	current := meta.SecurityRecord
	byAuthObj := make(map[string][]protocol.ResourceHandle)
	for _, s := range meta.Supports {
		for _, r := range s.Resources {
			byAuthObj[r.AuthorizationID] = append(byAuthObj[r.AuthorizationID], r)
		}
	}
	objects := make([]string, 0, len(byAuthObj))
	for obj := range byAuthObj {
		objects = append(objects, obj)
	}
	sort.Strings(objects)

	metaSupports := make([]DerivedArtifactSupportMetadata, len(objects))
	recSupports := make([]protocol.DerivedArtifactSupportGroup, len(objects))
	for i, obj := range objects {
		resources := byAuthObj[obj]
		ids := make([]protocol.DerivedArtifactResourceIdentity, len(resources))
		for j, r := range resources {
			ids[j] = derivedArtifactIdentity(r)
		}
		sid := fmt.Sprintf("support-%03d", i)
		metaSupports[i] = DerivedArtifactSupportMetadata{
			SupportID: sid, Resources: resources, Complete: true,
		}
		recSupports[i] = protocol.DerivedArtifactSupportGroup{
			SupportID: sid, Resources: ids, Complete: true,
		}
	}
	record, err := protocol.NewDerivedArtifactSecurityRecord(
		current.Kind, protocol.DerivationAnySupport, current.Artifact,
		recSupports, current.SecurityDomain, authorizationForDerivedRecord(current),
	)
	if err != nil {
		t.Fatal(err)
	}
	meta.Supports = metaSupports
	meta.SecurityRecord = record
}

func authorizationForDerivedRecord(record protocol.DerivedArtifactSecurityRecord) protocol.AuthorizationContext {
	return protocol.AuthorizationContext{
		Version:  protocol.SecurityContractVersion,
		TenantID: record.TenantID, KnowledgeBaseID: record.KnowledgeBaseID,
		PrincipalID: record.PrincipalID, SessionID: "derived-read-session", RequestID: "derived-read-request",
		AgentID: record.AgentID, TaskID: record.TaskID,
		AuthorizationModelID: record.AuthorizationModelID, IdentityWatermark: record.IdentityWatermark,
		ACLWatermark: record.ACLWatermark, Consistency: record.Consistency,
	}
}

func batchCheckContainsObject(request authz.BatchCheckRequest, object string) bool {
	for _, check := range request.Checks {
		if check.Object == object {
			return true
		}
	}
	return false
}

func requireProtectedContentUnavailable(t *testing.T, err error) {
	t.Helper()
	if err != ErrProtectedContentUnavailable || !errors.Is(err, ErrProtectedContentUnavailable) ||
		err.Error() != ErrProtectedContentUnavailable.Error() {
		t.Fatalf("error = %v, want exact %v", err, ErrProtectedContentUnavailable)
	}
}
