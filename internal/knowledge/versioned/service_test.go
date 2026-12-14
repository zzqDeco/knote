package versioned

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/zzqDeco/knote/internal/catalog"
	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/internal/repository"
)

func TestServiceBuildQueryAndEvalNative(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryRepo()
	repo.sources["sources/intro.md"] = "# Intro\n\nknote is a pure-Go permissioned knowledge foundation.\n"
	svc := New(Options{
		Workspace: repo.config.Workspace,
		Repo:      repo,
	})
	if svc.Mode() != ModeNative {
		t.Fatalf("default mode = %q, want %q", svc.Mode(), ModeNative)
	}

	build, err := svc.Build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if build.Manifest.DocumentCount != 1 || build.Manifest.ChunkCount != 1 {
		t.Fatalf("unexpected build manifest: %+v", build.Manifest)
	}
	if repo.artifacts.Manifest.DocumentCount != 1 {
		t.Fatalf("artifacts were not written: %+v", repo.artifacts.Manifest)
	}
	if got := build.BuildData["mode"]; got != string(ModeNative) {
		t.Fatalf("build_data.mode = %v, want %q", got, ModeNative)
	}

	answer, err := svc.Query(ctx, "what is knote?")
	if err != nil {
		t.Fatal(err)
	}
	if answer.Mode != string(ModeNative) || !strings.Contains(answer.Answer, "Built 1 documents and 1 chunks.") {
		t.Fatalf("unexpected answer: %+v", answer)
	}

	report, err := svc.Eval(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 1 || report.AdapterErrors != 0 || report.KnowledgeHash != repo.hash {
		t.Fatalf("unexpected eval report: %+v", report)
	}
	if len(repo.eval.Results) != 1 || repo.eval.Results[0].KnowledgeHash != repo.hash {
		t.Fatalf("eval results were not persisted with current hash: %+v", repo.eval.Results)
	}
}

func TestServiceQueryWithoutArtifactsReportsGuidance(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryRepo()
	svc := New(Options{
		Workspace: repo.config.Workspace,
		Repo:      repo,
	})
	answer, err := svc.Query(ctx, "what is here?")
	if err != nil {
		t.Fatal(err)
	}
	if answer.Mode != string(ModeNative) || answer.Uncertainty == "" {
		t.Fatalf("expected native guidance answer, got %+v", answer)
	}
}

func TestServiceBuildArtifactsAreStableAndClaimsAreSourceBacked(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryRepo()
	repo.sourceModTimes["sources/long.md"] = time.Unix(42, 0).UTC()
	repo.sources["sources/long.md"] = "# Long\n\n" + strings.Repeat("hello world ", 120)
	svc := New(Options{
		Workspace: repo.config.Workspace,
		Repo:      repo,
		Mode:      ModeNative,
	})

	first, err := svc.Build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	firstManifest, err := json.Marshal(first.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	repo.sourceModTimes["sources/long.md"] = time.Unix(99, 0).UTC()
	second, err := svc.Build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	secondManifest, err := json.Marshal(second.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	if string(firstManifest) != string(secondManifest) {
		t.Fatalf("manifest changed on no-op rebuild:\nfirst=%s\nsecond=%s", firstManifest, secondManifest)
	}
	firstBundle, err := json.Marshal(first.BundleManifest)
	if err != nil {
		t.Fatal(err)
	}
	secondBundle, err := json.Marshal(second.BundleManifest)
	if err != nil {
		t.Fatal(err)
	}
	if string(firstBundle) != string(secondBundle) {
		t.Fatalf("v2 bundle manifest changed on no-op rebuild:\nfirst=%s\nsecond=%s", firstBundle, secondBundle)
	}
	if noop, _ := second.BuildData["idempotent_noop"].(bool); !noop {
		t.Fatalf("unchanged build did not report idempotent_noop=true: %+v", second.BuildData)
	}
	if !first.Manifest.GeneratedAt.Equal(time.Unix(0, 0).UTC()) {
		t.Fatalf("generated_at must exclude source mtimes, got %s", first.Manifest.GeneratedAt)
	}
	if len(repo.artifacts.Chunks) < 2 {
		t.Fatalf("test source did not split into multiple chunks: %+v", repo.artifacts.Chunks)
	}
	if got, want := len(repo.artifacts.Entities), len(repo.artifacts.Chunks)+1; got != want {
		t.Fatalf("entity count = %d, want one source-backed statement per chunk plus one document entity (%d): %+v", got, want, repo.artifacts.Entities)
	}
	var documentEntity protocol.Entity
	for _, entity := range repo.artifacts.Entities {
		if entity.Type == "Document" {
			documentEntity = entity
			break
		}
	}
	if documentEntity.EntityID == "" {
		t.Fatalf("document entity was not emitted: %+v", repo.artifacts.Entities)
	}
	if got, want := len(documentEntity.EvidenceChunkIDs), len(repo.artifacts.Chunks); got != want {
		t.Fatalf("document entity evidence chunk count = %d, want %d", got, want)
	}
	if first.BundleManifest.GraphBindingContractVersion != protocol.GraphBindingContractVersion {
		t.Fatalf("graph binding contract version = %d", first.BundleManifest.GraphBindingContractVersion)
	}
	if want := fmt.Sprintf("graph_binding_contract:\n  version: %d\n", protocol.GraphBindingContractVersion); !strings.Contains(repo.artifacts.SchemaYAML, want) {
		t.Fatalf("build schema graph binding contract = %q, want %q", repo.artifacts.SchemaYAML, want)
	}
	if got, want := len(repo.artifacts.GraphBindings), repo.artifacts.ProjectionResourceCount; got != want {
		t.Fatalf("graph binding count = %d, want %d", got, want)
	}
	if err := protocol.ValidateGraphResourceBindings(repo.artifacts.GraphBindings); err != nil {
		t.Fatalf("graph bindings: %v", err)
	}
	var derivedMetadata *catalog.ResourceMetadata
	var projection catalog.Projection
	if err := json.Unmarshal(repo.artifacts.ProjectionJSON, &projection); err != nil {
		t.Fatalf("projection JSON: %v", err)
	}
	for index := range projection.Resources {
		if projection.Resources[index].Type == protocol.ResourceDerivedArtifact {
			derivedMetadata = &projection.Resources[index]
			break
		}
	}
	var derivedSecurity *protocol.DerivedArtifactSecurityRecord
	if derivedMetadata != nil {
		derivedSecurity = derivedMetadata.DerivedArtifactSecurity
	}
	if derivedSecurity == nil || derivedSecurity.Kind != string(protocol.DerivedArtifactSummary) ||
		derivedSecurity.DerivationMode != protocol.DerivationAllRequired || len(derivedSecurity.Supports) != 1 ||
		len(derivedSecurity.Supports[0].Resources) != len(repo.artifacts.Documents)+len(repo.artifacts.Chunks) {
		t.Fatalf("materialized summary security = %#v", derivedSecurity)
	}
	if len(derivedMetadata.Dependencies) != len(repo.artifacts.Documents)+len(repo.artifacts.Chunks) {
		t.Fatalf("materialized summary dependencies = %v", derivedMetadata.Dependencies)
	}
	boundResources := make(map[protocol.ResourceID]struct{}, len(derivedSecurity.Supports[0].Resources))
	for _, resource := range derivedSecurity.Supports[0].Resources {
		boundResources[resource.ResourceID] = struct{}{}
	}
	for _, chunk := range repo.artifacts.Chunks {
		if _, ok := boundResources[protocol.ResourceID(chunk.ChunkID)]; !ok {
			t.Fatalf("summary security omitted chunk %s", chunk.ChunkID)
		}
	}
	if err := derivedSecurity.Validate(); err != nil {
		t.Fatalf("materialized summary security: %v", err)
	}
	if got, want := len(repo.artifacts.ClaimBindings), len(repo.artifacts.Claims); got != want {
		t.Fatalf("source-backed Claim binding count = %d, want %d: %+v", got, want, repo.artifacts.ClaimBindings)
	}
	if err := protocol.ValidateClaimTripleBindings(repo.artifacts.GraphBindings, repo.artifacts.ClaimBindings); err != nil {
		t.Fatalf("Claim bindings: %v", err)
	}
	for _, binding := range repo.artifacts.ClaimBindings {
		if binding.PredicateKey == "" || binding.SourceVersion == "" || len(binding.Supports) != 1 ||
			len(binding.Supports[0].ProvenanceResourceIDs) != 1 {
			t.Fatalf("source-backed Claim binding lost its semantic or support contract: %+v", binding)
		}
	}
	filePaths := make(map[string]bool, len(first.BundleManifest.Files))
	for _, file := range first.BundleManifest.Files {
		filePaths[file.Path] = true
	}
	if !filePaths[protocol.GraphBindingsArtifactPath] || !filePaths[protocol.ClaimBindingsArtifactPath] {
		t.Fatalf("bundle manifest omitted graph binding files: %+v", first.BundleManifest.Files)
	}
}

func TestServiceBuildUsesProjectionIsolatedNamespaceAndMetadata(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryRepo()
	repo.config.Knowledge.Namespace = "Team Knowledge"
	repo.sources["sources/intro.md"] = "first\n"
	svc := New(Options{Workspace: repo.config.Workspace, Repo: repo, Mode: ModeNative})

	first, err := svc.Build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(first.BundleManifest.Namespace, "Team_Knowledge__prj_") {
		t.Fatalf("namespace was not canonical and projection isolated: %q", first.BundleManifest.Namespace)
	}
	if first.BundleManifest.ProjectionVersion != first.BundleManifest.ProjectionID ||
		first.BundleManifest.AuthorizationVersion == "" {
		t.Fatalf("projection/authz metadata is inconsistent: %+v", first.BundleManifest)
	}
	answer, err := svc.Query(ctx, "what is here?")
	if err != nil {
		t.Fatal(err)
	}
	if answer.ProjectionVersion != first.BundleManifest.ProjectionVersion || answer.Namespace != first.BundleManifest.Namespace ||
		answer.AuthorizationObject != first.BundleManifest.AuthorizationObject ||
		answer.AuthorizationVersion != first.BundleManifest.AuthorizationVersion {
		t.Fatalf("retrieval metadata does not match serving build: answer=%+v manifest=%+v", answer, first.BundleManifest)
	}

	repo.sources["sources/intro.md"] = "second\n"
	firstDocumentID := repo.artifacts.Documents[0].DocumentID
	second, err := svc.Build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if second.BundleManifest.ProjectionID == first.BundleManifest.ProjectionID ||
		second.BundleManifest.Namespace == first.BundleManifest.Namespace ||
		second.BundleManifest.AuthorizationObject != first.BundleManifest.AuthorizationObject ||
		second.BundleManifest.AuthorizationVersion != first.BundleManifest.AuthorizationVersion {
		t.Fatalf("content-only projection change altered identity isolation or ACL version:\nfirst=%+v\nsecond=%+v", first.BundleManifest, second.BundleManifest)
	}
	if repo.artifacts.Documents[0].DocumentID != firstDocumentID {
		t.Fatalf("content update changed stable document identity: first=%s second=%s", firstDocumentID, repo.artifacts.Documents[0].DocumentID)
	}

	// Changing namespace starts a distinct projection scope.
	repo.config.Knowledge.Namespace = "Other_KB"
	third, err := svc.Build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if third.BundleManifest.AuthorizationObject == second.BundleManifest.AuthorizationObject ||
		third.BundleManifest.ProjectionVersion == second.BundleManifest.ProjectionVersion {
		t.Fatalf("namespace change did not start new projection scope: second=%+v third=%+v", second.BundleManifest, third.BundleManifest)
	}
}

func TestProjectionIdentityExcludesAbsoluteWorkspacePaths(t *testing.T) {
	ctx := context.Background()
	build := func(workspace string) BuildResult {
		repo := newMemoryRepo()
		repo.config.Workspace = workspace
		repo.config.Knowledge.Namespace = "PortableKB"
		repo.sources["sources/intro.md"] = "portable\n"
		result, err := New(Options{Workspace: workspace, Repo: repo, Mode: ModeNative}).Build(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(repo.artifacts.ProjectionJSON), workspace) {
			t.Fatalf("public projection contains absolute workspace path %q", workspace)
		}
		return result
	}
	first := build("/private/checkout/one")
	second := build("/different/checkout/two")
	if first.BundleManifest.ProjectionVersion != second.BundleManifest.ProjectionVersion ||
		first.BundleManifest.Namespace != second.BundleManifest.Namespace {
		t.Fatalf("absolute workspace path changed projection identity: first=%+v second=%+v", first.BundleManifest, second.BundleManifest)
	}
}

func TestServiceFailedStageLeavesCatalogAndArtifactPointersServingPriorVersionAndAllowsRetry(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryRepo()
	repo.config.Knowledge.Namespace = "FailureTest"
	repo.sources["sources/intro.md"] = "first\n"
	svc := New(Options{Workspace: repo.config.Workspace, Repo: repo, Mode: ModeNative})
	first, err := svc.Build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	repo.stageErr = errors.New("injected stage failure")
	repo.sources["sources/intro.md"] = "second\n"
	failed, err := svc.Build(ctx)
	if err == nil || !strings.Contains(err.Error(), "injected stage failure") {
		t.Fatalf("expected projection stage failure, result=%+v err=%v", failed, err)
	}
	if repo.artifacts.BundleManifest.ProjectionVersion != first.BundleManifest.ProjectionVersion {
		t.Fatalf("failed projection replaced artifact pointer: got=%s want=%s",
			repo.artifacts.BundleManifest.ProjectionVersion, first.BundleManifest.ProjectionVersion)
	}
	empty, err := emptyBaseProjection(catalog.Scope{TenantID: localTenantID, KnowledgeBaseID: canonicalNamespace(repo.config.Knowledge.Namespace)})
	if err != nil {
		t.Fatal(err)
	}
	store, err := catalog.NewProjectionStore(projectionJournalRoot(
		repo.projectionRoot, empty.Version, first.BundleManifest.ProjectionVersion,
	))
	if err != nil {
		t.Fatal(err)
	}
	pointer, err := store.ServingPointer()
	if err != nil {
		t.Fatal(err)
	}
	if pointer.ProjectionVersion != first.BundleManifest.ProjectionVersion {
		t.Fatalf("failed projection advanced catalog pointer: got=%s want=%s", pointer.ProjectionVersion, first.BundleManifest.ProjectionVersion)
	}

	// Clearing stage error allows retrying unchanged projection cleanly.
	repo.stageErr = nil
	recovered, err := svc.Build(ctx)
	if err != nil {
		t.Fatalf("retry unchanged failed projection: %v", err)
	}
	if recovered.BundleManifest.ProjectionVersion != failed.BundleManifest.ProjectionVersion ||
		repo.artifacts.BundleManifest.ProjectionVersion != failed.BundleManifest.ProjectionVersion {
		t.Fatalf("retry did not publish failed projection identity: failed=%s recovered=%s current=%s",
			failed.BundleManifest.ProjectionVersion, recovered.BundleManifest.ProjectionVersion,
			repo.artifacts.BundleManifest.ProjectionVersion)
	}
}

func TestCanonicalProjectionVersionIncludesGraphBindingContract(t *testing.T) {
	scope := catalog.Scope{TenantID: "tenant", KnowledgeBaseID: "knowledge-base"}
	snapshot, err := catalog.NewSourceSnapshot(scope, "workspace", "source-v1", "domain", nil)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := canonicalProjectionVersion(scope, snapshot.Ref(), "acl-v1", "build-v1", 0)
	if err != nil {
		t.Fatal(err)
	}
	graphBound, err := canonicalProjectionVersion(
		scope,
		snapshot.Ref(),
		"acl-v1",
		"build-v1",
		protocol.GraphBindingContractVersion,
	)
	if err != nil {
		t.Fatal(err)
	}
	if graphBound == legacy {
		t.Fatalf("graph binding contract reused legacy projection version %s", graphBound)
	}
}

func TestCanonicalProjectionVersionBumpsForDerivedSecurityPayload(t *testing.T) {
	scope := catalog.Scope{TenantID: "tenant", KnowledgeBaseID: "knowledge-base"}
	snapshot, err := catalog.NewSourceSnapshot(scope, "workspace", "source-v1", "domain", nil)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := canonicalProjectionVersionForSchema(
		"artifact-bundle-v2", scope, snapshot.Ref(), "acl-v1", "build-v1", protocol.GraphBindingContractVersion,
	)
	if err != nil {
		t.Fatal(err)
	}
	current, err := canonicalProjectionVersion(
		scope, snapshot.Ref(), "acl-v1", "build-v1", protocol.GraphBindingContractVersion,
	)
	if err != nil {
		t.Fatal(err)
	}
	if projectionSchema != "artifact-bundle-v3" || current == legacy {
		t.Fatalf("derived security payload reused legacy projection identity %s", current)
	}
}

func TestServiceBuildFailsClosedWhenSourcesAreAllBlank(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryRepo()
	repo.sources["sources/blank.md"] = " \n\t\r\n"
	repo.sources["sources/also-blank.txt"] = "\n\n"
	svc := New(Options{Workspace: repo.config.Workspace, Repo: repo, Mode: ModeNative})

	_, err := svc.Build(ctx)
	if err == nil || !strings.Contains(err.Error(), "sources contain no non-blank content") {
		t.Fatalf("all-blank sources error = %v", err)
	}
	if repo.writeArtifactsCalls != 0 {
		t.Fatalf("all-blank sources staged artifacts %d time(s)", repo.writeArtifactsCalls)
	}
}

func TestServiceDivergentSuccessorAfterCheckoutIgnoresStalePrivateJournal(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryRepo()
	repo.config.Knowledge.Namespace = "CheckoutJournalTest"
	svc := New(Options{Workspace: repo.config.Workspace, Repo: repo, Mode: ModeNative})

	repo.sources["sources/intro.md"] = "base\n"
	base, err := svc.Build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	baseArtifacts := repo.artifacts
	repo.sources["sources/intro.md"] = "branch-a\n"
	branchA, err := svc.Build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	repo.artifacts = baseArtifacts
	repo.stagedArtifacts = repository.ArtifactSet{}
	repo.sources["sources/intro.md"] = "branch-b\n"
	branchB, err := svc.Build(ctx)
	if err != nil {
		t.Fatalf("build divergent checked-out successor: %v", err)
	}
	if branchB.BundleManifest.ProjectionVersion == branchA.BundleManifest.ProjectionVersion ||
		branchB.BundleManifest.ProjectionVersion == base.BundleManifest.ProjectionVersion {
		t.Fatalf("divergent checkout reused projection: base=%s branch-a=%s branch-b=%s",
			base.BundleManifest.ProjectionVersion, branchA.BundleManifest.ProjectionVersion,
			branchB.BundleManifest.ProjectionVersion)
	}
	for _, successor := range []string{branchA.BundleManifest.ProjectionVersion, branchB.BundleManifest.ProjectionVersion} {
		if _, err := os.Stat(projectionJournalRoot(repo.projectionRoot, base.BundleManifest.ProjectionVersion, successor)); err != nil {
			t.Fatalf("successor journal %s: %v", successor, err)
		}
	}
}

func TestServiceDivergentSuccessorRejectsChangedPublicBase(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryRepo()
	repo.config.Knowledge.Namespace = "PublicCASTest"
	svc := service{workspace: repo.config.Workspace, repo: repo, mode: ModeNative}

	repo.sources["sources/intro.md"] = "base\n"
	if _, err := svc.Build(ctx); err != nil {
		t.Fatal(err)
	}
	baseArtifacts := repo.artifacts
	repo.sources["sources/intro.md"] = "branch-a\n"
	if _, err := svc.Build(ctx); err != nil {
		t.Fatal(err)
	}
	branchAArtifacts := repo.artifacts
	repo.artifacts = baseArtifacts
	repo.sources["sources/intro.md"] = "branch-b\n"
	artifacts, build, err := svc.prepareArtifactProjection(ctx)
	if err != nil {
		t.Fatal(err)
	}
	repo.artifacts = branchAArtifacts
	if _, err := svc.executeProjectionBuild(ctx, artifacts, build); err == nil ||
		!strings.Contains(err.Error(), "public projection base changed") {
		t.Fatalf("changed public base error = %v, want stale-base rejection", err)
	}
	if repo.artifacts.BundleManifest.ProjectionVersion != branchAArtifacts.BundleManifest.ProjectionVersion {
		t.Fatal("stale successor replaced the changed public base")
	}
}

func TestServiceArtifactPointerFailureRollsBackCatalogAndRetryCommitsTogether(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryRepo()
	repo.config.Knowledge.Namespace = "RecoveryTest"
	repo.sources["sources/intro.md"] = "first\n"
	svc := New(Options{Workspace: repo.config.Workspace, Repo: repo, Mode: ModeNative})
	first, err := svc.Build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	repo.sources["sources/intro.md"] = "second\n"
	repo.publishErr = errors.New("injected public pointer failure")
	failed, err := svc.Build(ctx)
	if err == nil || !strings.Contains(err.Error(), "injected public pointer failure") {
		t.Fatalf("expected public pointer failure, result=%+v err=%v", failed, err)
	}
	if repo.artifacts.BundleManifest.ProjectionVersion != first.BundleManifest.ProjectionVersion {
		t.Fatal("failed public pointer publication changed selected artifacts")
	}
	store, err := catalog.NewProjectionStore(projectionJournalRoot(
		repo.projectionRoot,
		first.BundleManifest.ProjectionVersion,
		failed.BundleManifest.ProjectionVersion,
	))
	if err != nil {
		t.Fatal(err)
	}
	servingAfterFailure, err := store.ServingProjection()
	if err != nil {
		t.Fatal(err)
	}
	if servingAfterFailure.Version != first.BundleManifest.ProjectionVersion {
		t.Fatalf("artifact failure left Catalog at %s while artifacts served %s",
			servingAfterFailure.Version, repo.artifacts.BundleManifest.ProjectionVersion)
	}
	rolledBackCandidate := filepath.Join(store.Root(), "projections", failed.BundleManifest.ProjectionVersion+".json")
	if _, err := os.Stat(rolledBackCandidate); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rolled back Catalog candidate still exists: %v", err)
	}
	repo.publishErr = nil
	recovered, err := svc.Build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.BundleManifest.ProjectionVersion != failed.BundleManifest.ProjectionVersion ||
		repo.artifacts.BundleManifest.ProjectionVersion != failed.BundleManifest.ProjectionVersion {
		t.Fatalf("retry did not finish the catalog-selected projection: failed=%s recovered=%s current=%s",
			failed.BundleManifest.ProjectionVersion, recovered.BundleManifest.ProjectionVersion,
			repo.artifacts.BundleManifest.ProjectionVersion)
	}
	servingAfterRetry, err := store.ServingProjection()
	if err != nil {
		t.Fatal(err)
	}
	if servingAfterRetry.Version != repo.artifacts.BundleManifest.ProjectionVersion ||
		servingAfterRetry.Version != recovered.BundleManifest.ProjectionVersion {
		t.Fatalf("retry diverged Catalog and artifact pointers: catalog=%s artifact=%s result=%s",
			servingAfterRetry.Version, repo.artifacts.BundleManifest.ProjectionVersion,
			recovered.BundleManifest.ProjectionVersion)
	}
}

func TestServiceBuildUsesUTF8SafeChunksAndClaims(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryRepo()
	repo.sources["sources/中文.md"] = "# 中文\n\n" + strings.Repeat("知识", 700)
	svc := New(Options{
		Workspace: repo.config.Workspace,
		Repo:      repo,
		Mode:      ModeNative,
	})

	if _, err := svc.Build(ctx); err != nil {
		t.Fatal(err)
	}
	if len(repo.artifacts.Chunks) < 2 {
		t.Fatalf("test source did not split into multiple chunks: %+v", repo.artifacts.Chunks)
	}
	for _, chunk := range repo.artifacts.Chunks {
		if !utf8.ValidString(chunk.Text) || strings.Contains(chunk.Text, "\ufffd") {
			t.Fatalf("chunk contains invalid UTF-8 or replacement rune: %+v", chunk)
		}
	}
	for _, claim := range repo.artifacts.Claims {
		if !utf8.ValidString(claim.Text) || strings.Contains(claim.Text, "\ufffd") {
			t.Fatalf("claim contains invalid UTF-8 or replacement rune: %+v", claim)
		}
	}
}

func TestVersionedServiceDelegatesVersionOperations(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryRepo()
	repo.status = repository.Status{Branch: "main", Raw: "clean"}
	repo.diff = "diff output"
	repo.versions = []repository.Version{{Hash: "abcdef", ShortHash: "abcdef", Subject: "initial", Current: true}}
	repo.commitResult = repository.CommitResult{Hash: "123456", Summary: "committed"}
	svc := New(Options{
		Workspace: repo.config.Workspace,
		Repo:      repo,
		Versions:  repo,
		Mode:      ModeNative,
	})

	status, err := svc.Status(ctx)
	if err != nil || status.Branch != "main" {
		t.Fatalf("unexpected status: status=%+v err=%v", status, err)
	}
	diff, err := svc.Diff(ctx, "HEAD~1")
	if err != nil || diff != "diff output" || repo.diffRef != "HEAD~1" {
		t.Fatalf("unexpected diff: diff=%q ref=%q err=%v", diff, repo.diffRef, err)
	}
	versions, err := svc.Versions(ctx, 20)
	if err != nil || len(versions) != 1 || versions[0].ShortHash != "abcdef" {
		t.Fatalf("unexpected versions: versions=%+v err=%v", versions, err)
	}
	commit, err := svc.Commit(ctx, "knowledge update")
	if err != nil || commit.Hash != "123456" || repo.commitMessage != "knowledge update" {
		t.Fatalf("unexpected commit: commit=%+v message=%q err=%v", commit, repo.commitMessage, err)
	}
	if err := svc.Release(ctx, "v0.1.1"); err != nil || repo.tagged != "v0.1.1" {
		t.Fatalf("unexpected release: tag=%q err=%v", repo.tagged, err)
	}
	if err := svc.Checkout(ctx, "main", repository.CheckoutOptions{AllowDirty: true}); err != nil {
		t.Fatalf("checkout failed: %v", err)
	}
	if repo.checkoutRef != "main" || !repo.checkoutOpts.AllowDirty {
		t.Fatalf("unexpected checkout call: ref=%q opts=%+v", repo.checkoutRef, repo.checkoutOpts)
	}
}

func TestVersionedPackageImportBoundary(t *testing.T) {
	out, err := exec.Command("go", "list", "-f", "{{join .Imports \"\\n\"}}", ".").Output()
	if err != nil {
		t.Fatalf("go list versioned imports: %v", err)
	}
	for _, forbidden := range []string{
		"/internal/agent",
		"/internal/runtime",
		"/internal/tui",
		"/internal/repository/local",
	} {
		if strings.Contains(string(out), forbidden) {
			t.Fatalf("knowledge imports forbidden package %s:\n%s", forbidden, out)
		}
	}
}

type memoryRepo struct {
	config              repository.Config
	sources             map[string]string
	sourceModTimes      map[string]time.Time
	artifacts           repository.ArtifactSet
	stagedArtifacts     repository.ArtifactSet
	writeArtifactsCalls int
	stageErr            error
	publishErr          error
	eval                repository.EvalReport
	hash                string
	status              repository.Status
	diff                string
	diffRef             string
	versions            []repository.Version
	commitResult        repository.CommitResult
	commitMessage       string
	tagged              string
	checkoutRef         string
	checkoutOpts        repository.CheckoutOptions
	projectionRoot      string
}

func newMemoryRepo() *memoryRepo {
	projectionRoot, err := os.MkdirTemp("", "knote-versioned-projections-")
	if err != nil {
		panic(err)
	}
	return &memoryRepo{
		config:         repository.Config{Workspace: "/memory"},
		sources:        map[string]string{},
		sourceModTimes: map[string]time.Time{},
		hash:           "current-knowledge-hash",
		projectionRoot: projectionRoot,
	}
}

func (r *memoryRepo) Config(context.Context) (repository.Config, error) {
	return r.config, nil
}

func (r *memoryRepo) SaveConfig(_ context.Context, cfg repository.Config) error {
	r.config = cfg
	return nil
}

func (r *memoryRepo) ListSources(context.Context) ([]repository.Source, error) {
	out := make([]repository.Source, 0, len(r.sources))
	for path, content := range r.sources {
		modTime := time.Unix(1, 0).UTC()
		if configured := r.sourceModTimes[path]; !configured.IsZero() {
			modTime = configured.UTC()
		}
		out = append(out, repository.Source{
			Path:    path,
			Size:    int64(len(content)),
			ModTime: modTime,
		})
	}
	return out, nil
}

func (r *memoryRepo) ReadSource(_ context.Context, path string) ([]byte, error) {
	return []byte(r.sources[path]), nil
}

func (r *memoryRepo) WriteArtifacts(_ context.Context, set repository.ArtifactSet) error {
	r.writeArtifactsCalls++
	r.artifacts = set
	return nil
}

func (r *memoryRepo) StageArtifacts(_ context.Context, set repository.ArtifactSet) error {
	if r.stageErr != nil {
		return r.stageErr
	}
	r.writeArtifactsCalls++
	r.stagedArtifacts = set
	return nil
}

func (r *memoryRepo) PublishArtifacts(
	context.Context,
	repository.ArtifactPublicationBase,
	protocol.ArtifactBundleManifest,
) error {
	if r.publishErr != nil {
		return r.publishErr
	}
	r.artifacts = r.stagedArtifacts
	return nil
}

func (r *memoryRepo) ReadCurrentProjection(context.Context) ([]byte, error) {
	if len(r.artifacts.ProjectionJSON) == 0 {
		return nil, repository.ErrArtifactCurrentNotFound
	}
	return append([]byte(nil), r.artifacts.ProjectionJSON...), nil
}

func (r *memoryRepo) ProjectionStoreRoot() string { return r.projectionRoot }

func (r *memoryRepo) ReadManifest(context.Context) (protocol.ArtifactManifest, error) {
	return r.artifacts.Manifest, nil
}

func (r *memoryRepo) ReadCurrentArtifactManifest(context.Context) (protocol.ArtifactBundleManifest, error) {
	if r.artifacts.BundleManifest.Version == 0 {
		return protocol.ArtifactBundleManifest{}, repository.ErrArtifactCurrentNotFound
	}
	return r.artifacts.BundleManifest, nil
}

func (r *memoryRepo) ReadSummaries(context.Context) ([]protocol.Summary, error) {
	return r.artifacts.Summaries, nil
}

func (r *memoryRepo) LoadQuestions(context.Context) ([]repository.EvalQuestion, error) {
	return []repository.EvalQuestion{{ID: "smoke", Question: "What does this knowledge base contain?"}}, nil
}

func (r *memoryRepo) WriteEval(_ context.Context, report repository.EvalReport) error {
	r.eval = report
	return nil
}

func (r *memoryRepo) EvalGate(context.Context) error {
	return nil
}

func (r *memoryRepo) KnowledgeHash(context.Context) (string, error) {
	return r.hash, nil
}

func (r *memoryRepo) Status(context.Context) (repository.Status, error) {
	return r.status, nil
}

func (r *memoryRepo) Diff(_ context.Context, ref string) (string, error) {
	r.diffRef = ref
	return r.diff, nil
}

func (r *memoryRepo) Versions(context.Context, int) ([]repository.Version, error) {
	return append([]repository.Version(nil), r.versions...), nil
}

func (r *memoryRepo) Commit(_ context.Context, message string) (repository.CommitResult, error) {
	r.commitMessage = message
	return r.commitResult, nil
}

func (r *memoryRepo) Tag(_ context.Context, tag string) error {
	r.tagged = tag
	return nil
}

func (r *memoryRepo) Checkout(_ context.Context, ref string, opts repository.CheckoutOptions) error {
	r.checkoutRef = ref
	r.checkoutOpts = opts
	return nil
}
