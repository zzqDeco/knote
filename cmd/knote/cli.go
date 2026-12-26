package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/catalog"
	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/knowledge/authorized/fixture"
	"github.com/zzqDeco/knote/internal/knowledge/hybrid"
	"github.com/zzqDeco/knote/internal/knowledge/primitive"
	"github.com/zzqDeco/knote/internal/knowledge/versioned"
	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/internal/repository/local"
)

func runBuildCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	fs.SetOutput(stderr)
	workspaceFlag := fs.String("workspace", ".", "workspace path")
	retainBundles := fs.Int("retain-bundles", 5, "number of recent artifact bundles to retain (0 disables GC)")
	noEmbed := fs.Bool("no-embed", false, "skip embedding generation even if KNOTE_EMBEDDING_ENDPOINT is set")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *retainBundles < 0 {
		fmt.Fprintln(stderr, "--retain-bundles must be non-negative")
		return 2
	}
	workspace, err := filepath.Abs(*workspaceFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	var embedder versioned.BuildEmbedder
	if !*noEmbed {
		emb, err := loadOptionalEmbedder()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if emb != nil {
			embedder = emb
		}
	}

	ctx := context.Background()
	store := local.New(workspace)
	svc := versioned.New(versioned.Options{
		Workspace: workspace,
		Repo:      store,
		Mode:      versioned.ModeNative,
		Embedder:  embedder,
	})
	res, err := svc.Build(ctx)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if *retainBundles > 0 {
		if _, pruneErr := store.PruneOldArtifactBundles(ctx, *retainBundles); pruneErr != nil {
			fmt.Fprintf(stderr, "warning: prune old artifact bundles: %v\n", pruneErr)
		}
	}
	if *jsonOut {
		return writeCLIJSON(stdout, stderr, res)
	}
	fmt.Fprintf(stdout, "built projection=%s namespace=%s documents=%d chunks=%d\n",
		res.BundleManifest.ProjectionVersion,
		res.BundleManifest.Namespace,
		res.Manifest.DocumentCount,
		res.Manifest.ChunkCount,
	)
	return 0
}

func runRetrieveCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("retrieve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", strings.TrimSpace(os.Getenv(remoteEndpointEnv)), "remote knote server base URL (default KNOTE_ENDPOINT)")
	token := fs.String("token", strings.TrimSpace(os.Getenv(remoteTokenEnv)), "bearer JWT token for remote --endpoint (default KNOTE_TOKEN)")
	workspaceFlag := fs.String("workspace", ".", "legacy local workspace path")
	query := fs.String("query", "", "retrieval query")
	fakeFlag := fs.Bool("fake", false, "run against built-in deterministic fake fixture")
	includePaths := fs.Bool("include-paths", false, "include graph traversal paths")
	topK := fs.Int("top-k", 0, "optional max number of primary evidence items (clamped to server limit)")
	pathPrefix := fs.String("path-prefix", "", "optional workspace source path/folder prefix filter")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if strings.TrimSpace(*query) == "" {
		fmt.Fprintln(stderr, "--query is required")
		return 2
	}
	if *topK < 0 || *topK > protocol.MaxQueryTopK {
		fmt.Fprintf(stderr, "--top-k must be between 0 and %d\n", protocol.MaxQueryTopK)
		return 2
	}
	if *pathPrefix != "" {
		if _, err := protocol.NormalizeQueryPathPrefix(*pathPrefix); err != nil {
			fmt.Fprintf(stderr, "invalid --path-prefix: %v\n", err)
			return 2
		}
	}

	fake := *fakeFlag || os.Getenv(permissionedFakeEnv) == "1"
	if strings.TrimSpace(*endpoint) != "" && !fake {
		client, err := newRemoteClient(*endpoint, *token, defaultRemoteTimeout, true)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		toolArgs := map[string]any{
			"query": *query,
		}
		if *includePaths {
			toolArgs["include_paths"] = true
		}
		if *topK > 0 {
			toolArgs["top_k"] = *topK
		}
		if strings.TrimSpace(*pathPrefix) != "" {
			toolArgs["path_prefix"] = strings.TrimSpace(*pathPrefix)
		}
		var payload struct {
			Mode                  string                   `json:"mode"`
			ProjectionVersion     string                   `json:"projection_version"`
			VisibilityFingerprint string                   `json:"visibility_fingerprint"`
			EvidencePackage       protocol.EvidencePackage `json:"evidence_package"`
			Paths                 []primitive.GeneratePath `json:"paths,omitempty"`
		}
		ctx, cancel := context.WithTimeout(context.Background(), defaultRemoteTimeout)
		defer cancel()
		if err := client.callMCPTool(ctx, "knote_retrieve_evidence", toolArgs, &payload); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if *jsonOut {
			return writeCLIJSON(stdout, stderr, payload)
		}
		fmt.Fprintf(stdout, "projection=%s items=%d\n", payload.ProjectionVersion, len(payload.EvidencePackage.Items))
		for _, item := range payload.EvidencePackage.Items {
			fmt.Fprintf(stdout, "[%s]%s (%s) %s\n", item.Citation.Handle, formatEvidenceSourceTag(item.Metadata), item.Resource.ResourceID, item.Content)
		}
		for _, item := range payload.EvidencePackage.SupportingEvidence {
			fmt.Fprintf(stdout, "supporting [%s]%s (%s) %s\n", item.Citation.Handle, formatEvidenceSourceTag(item.Metadata), item.Resource.ResourceID, item.Content)
		}
		return 0
	}

	workspace, err := filepath.Abs(*workspaceFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	ctx := context.Background()
	store := local.New(workspace)

	var (
		authSvc *authorized.Service
		authCtx protocol.AuthorizationContext
	)
	if fake {
		principal, err := permissionedFixturePrincipal()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		cache, err := authorized.NewQueryCache(permissionedQueryCacheSize)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		app, err := fixture.NewApplication(fixture.NewFakeBackend(), fixture.ApplicationOptions{
			Cache:            cache,
			RetrieverVersion: permissionedRetrieverVersion,
		})
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		authSvc = app.Service
		authCtx = fixture.Authorization(principal, "cli_retrieve")
	} else {
		principal, err := requiredPermissionedEnv(permissionedPrincipalEnv)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if err := authz.ValidateConcreteUserID(principal); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		watermark, err := requiredPermissionedEnv(permissionedIdentityWatermarkEnv)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		openFGA, err := loadServeOpenFGAConfig()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		authorizer, err := authz.NewOpenFGA(openFGA)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		loader, err := authorized.NewBundleEvidenceLoader(store)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		scope, err := loader.CurrentAuthorizationScope(ctx)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		vectorScorer, _, err := loadOptionalVectorScorer()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		primBackend, err := hybrid.New(hybrid.Options{Reader: store, VectorScorer: vectorScorer})
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		cache, err := authorized.NewQueryCache(permissionedQueryCacheSize)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		authSvc, err = authorized.New(authorized.Options{
			Backend:          primBackend,
			Authorizer:       authorizer,
			Loader:           loader,
			Cache:            cache,
			RetrieverVersion: permissionedRetrieverVersion,
			RetrieveLimit:    20,
			EvidenceLimit:    8,
			Traversal:        productionTraversalConfig(),
		})
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		protoConsistency := protocol.ConsistencyHigherConsistency
		if openFGA.Consistency == authz.ConsistencyMinimizeLatency {
			protoConsistency = protocol.ConsistencyMinimizeLatency
		}
		authCtx = protocol.AuthorizationContext{
			Version:              protocol.SecurityContractVersion,
			TenantID:             scope.TenantID,
			KnowledgeBaseID:      scope.KnowledgeBaseID,
			PrincipalID:          principal,
			SessionID:            "cli_retrieve",
			RequestID:            fmt.Sprintf("req_cli_%020d", permissionedRequestSequence.Add(1)),
			AuthorizationModelID: openFGA.AuthorizationModelID,
			IdentityWatermark:    watermark,
			ACLWatermark:         scope.ACLWatermark,
			Consistency:          protoConsistency,
		}
	}

	res, err := authSvc.RetrieveEvidence(ctx, protocol.QueryRequest{
		Question:      *query,
		Authorization: authCtx,
		TopK:          *topK,
		PathPrefix:    *pathPrefix,
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	payload := struct {
		Mode                  string                   `json:"mode"`
		ProjectionVersion     string                   `json:"projection_version"`
		VisibilityFingerprint string                   `json:"visibility_fingerprint"`
		EvidencePackage       protocol.EvidencePackage `json:"evidence_package"`
		Paths                 []primitive.GeneratePath `json:"paths,omitempty"`
	}{
		Mode:                  "evidence_only",
		ProjectionVersion:     res.Evidence.ProjectionVersion,
		VisibilityFingerprint: string(res.Evidence.VisibilityFingerprint),
		EvidencePackage:       res.Evidence,
	}
	if *includePaths {
		payload.Paths = res.Paths
	}
	if *jsonOut {
		return writeCLIJSON(stdout, stderr, payload)
	}
	fmt.Fprintf(stdout, "projection=%s items=%d\n", payload.ProjectionVersion, len(res.Evidence.Items))
	for _, item := range res.Evidence.Items {
		fmt.Fprintf(stdout, "[%s]%s (%s) %s\n", item.Citation.Handle, formatEvidenceSourceTag(item.Metadata), item.Resource.ResourceID, item.Content)
	}
	for _, item := range res.Evidence.SupportingEvidence {
		fmt.Fprintf(stdout, "supporting [%s]%s (%s) %s\n", item.Citation.Handle, formatEvidenceSourceTag(item.Metadata), item.Resource.ResourceID, item.Content)
	}
	return 0
}

func formatEvidenceSourceTag(meta protocol.EvidenceMetadata) string {
	if meta.SourcePath == "" {
		return ""
	}
	loc := meta.SourcePath
	if meta.HeadingPath != "" {
		loc += " § " + meta.HeadingPath
	}
	if meta.LineSpan[0] > 0 {
		loc += fmt.Sprintf(" (L%d-L%d)", meta.LineSpan[0], meta.LineSpan[1])
	}
	return " [" + loc + "]"
}

const dryRunPlaceholderULID = "00000000000000000000000000"

func runReconcileCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reconcile", flag.ContinueOnError)
	fs.SetOutput(stderr)
	workspaceFlag := fs.String("workspace", ".", "workspace path")
	orgID := fs.String("org", "", "organization identifier (required)")
	dryRun := fs.Bool("dry-run", false, "project structural tuples without writing to OpenFGA")
	full := fs.Bool("full", false, "ignore saved reconciliation state and perform a full bootstrap write")
	stateFile := fs.String("state-file", "", "structural reconciliation state file path (default <workspace>/.knote/openfga_structural_state.json)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if strings.TrimSpace(*orgID) == "" {
		fmt.Fprintln(stderr, "--org is required")
		return 2
	}
	stateFileSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "state-file" {
			stateFileSet = true
		}
	})
	if stateFileSet && strings.TrimSpace(*stateFile) == "" {
		fmt.Fprintln(stderr, "--state-file cannot be empty")
		return 2
	}
	workspace, err := filepath.Abs(*workspaceFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	statePath := filepath.Join(workspace, ".knote", "openfga_structural_state.json")
	if stateFileSet {
		statePath, err = filepath.Abs(strings.TrimSpace(*stateFile))
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}

	ctx := context.Background()
	store := local.New(workspace)
	projBytes, err := store.ReadCurrentProjection(ctx)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var proj catalog.Projection
	if err := json.Unmarshal(projBytes, &proj); err != nil {
		fmt.Fprintf(stderr, "decode projection: %v\n", err)
		return 1
	}
	structural, err := authz.ProjectCatalogStructuralTuples(proj, strings.TrimSpace(*orgID))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	var (
		prevState authz.StructuralReconcileState
		hasState  bool
	)
	if !*full {
		prevState, hasState, err = authz.LoadStructuralReconcileState(statePath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}

	var (
		openFGA authz.OpenFGAConfig
		storeID string
		modelID string
	)
	if *dryRun {
		storeID = strings.TrimSpace(os.Getenv(openFGAStoreIDEnv))
		if storeID == "" {
			if hasState {
				storeID = prevState.StoreID
			} else {
				storeID = dryRunPlaceholderULID
			}
		}
		modelID = strings.TrimSpace(os.Getenv(openFGAModelIDEnv))
		if modelID == "" {
			if hasState {
				modelID = prevState.AuthorizationModelID
			} else {
				modelID = dryRunPlaceholderULID
			}
		}
	} else {
		openFGA, err = loadServeOpenFGAConfig()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		storeID = openFGA.StoreID
		modelID = openFGA.AuthorizationModelID
	}

	var prev authz.StructuralTupleProjection
	if !*full {
		prev = authz.PreviousProjectionForScope(prevState, hasState, storeID, modelID, structural)
	}
	writeReq, err := authz.PlanStructuralTupleDelta(storeID, modelID, prev, structural)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	applied := false
	if !*dryRun {
		authorizer, err := authz.NewOpenFGA(openFGA)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if err := authorizer.ApplyTupleChanges(ctx, writeReq); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		nextState := authz.StructuralReconcileState{
			Version:              authz.StructuralReconcileStateVersion,
			StoreID:              openFGA.StoreID,
			AuthorizationModelID: openFGA.AuthorizationModelID,
			Projection:           structural,
			UpdatedAt:            time.Now().UTC(),
		}
		if err := authz.SaveStructuralReconcileState(statePath, nextState); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		applied = true
	}

	summary := struct {
		ProjectionVersion   string        `json:"projection_version"`
		OrganizationObject  string        `json:"organization_object"`
		KnowledgeBaseObject string        `json:"knowledge_base_object"`
		TupleCount          int           `json:"tuple_count"`
		WritesCount         int           `json:"writes_count"`
		DeletesCount        int           `json:"deletes_count"`
		Applied             bool          `json:"applied"`
		Tuples              []authz.Tuple `json:"tuples,omitempty"`
	}{
		ProjectionVersion:   structural.ProjectionVersion,
		OrganizationObject:  structural.OrganizationObject,
		KnowledgeBaseObject: structural.KnowledgeBaseObject,
		TupleCount:          len(structural.Tuples),
		WritesCount:         len(writeReq.Writes),
		DeletesCount:        len(writeReq.Deletes),
		Applied:             applied,
	}
	if *jsonOut {
		if *dryRun {
			summary.Tuples = structural.Tuples
		}
		return writeCLIJSON(stdout, stderr, summary)
	}
	fmt.Fprintf(stdout, "projection=%s org=%s kb=%s tuples=%d writes=%d deletes=%d applied=%t\n",
		summary.ProjectionVersion, summary.OrganizationObject, summary.KnowledgeBaseObject,
		summary.TupleCount, summary.WritesCount, summary.DeletesCount, summary.Applied)
	return 0
}

func runRevokeCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("revoke", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", "http://127.0.0.1:8090", "knote serve base URL")
	resourcesRaw := fs.String("resource", "", "comma-separated resource_ids to revoke")
	sourcesRaw := fs.String("source", "", "comma-separated source file paths or folder prefixes to revoke")
	retire := fs.Bool("retire", false, "globally retire resources in addition to cache epoch invalidation")
	refresh := fs.Bool("refresh", false, "trigger /v1/admin/refresh instead of /v1/admin/revoke")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	adminToken, err := requiredPermissionedEnv(adminTokenEnv)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	baseURL := strings.TrimRight(strings.TrimSpace(*endpoint), "/")
	if baseURL == "" {
		fmt.Fprintln(stderr, "--endpoint is required")
		return 2
	}

	var targetURL string
	var bodyBytes []byte
	if *refresh {
		targetURL = baseURL + "/v1/admin/refresh"
	} else {
		var resourceIDs []protocol.ResourceID
		for _, part := range strings.Split(*resourcesRaw, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			id := protocol.ResourceID(trimmed)
			if err := id.Validate(); err != nil {
				fmt.Fprintf(stderr, "invalid resource id %q: %v\n", trimmed, err)
				return 2
			}
			resourceIDs = append(resourceIDs, id)
		}
		var sourcePaths []string
		for _, part := range strings.Split(*sourcesRaw, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			normalized, err := protocol.NormalizeQueryPathPrefix(trimmed)
			if err != nil {
				fmt.Fprintf(stderr, "invalid source path %q: %v\n", trimmed, err)
				return 2
			}
			sourcePaths = append(sourcePaths, normalized)
		}
		if len(resourceIDs) == 0 && len(sourcePaths) == 0 {
			fmt.Fprintln(stderr, "--resource or --source is required unless --refresh is set")
			return 2
		}
		targetURL = baseURL + "/v1/admin/revoke"
		bodyBytes, err = json.Marshal(struct {
			ResourceIDs []protocol.ResourceID `json:"resource_ids,omitempty"`
			SourcePaths []string              `json:"source_paths,omitempty"`
			Retire      bool                  `json:"retire,omitempty"`
		}{
			ResourceIDs: resourceIDs,
			SourcePaths: sourcePaths,
			Retire:      *retire,
		})
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	req.Header.Set("Authorization", "Bearer "+adminToken)
	if len(bodyBytes) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		fmt.Fprintf(stderr, "admin endpoint returned HTTP %d: %s\n", resp.StatusCode, strings.TrimSpace(string(respBody)))
		return 1
	}
	if *jsonOut {
		fmt.Fprintln(stdout, strings.TrimSpace(string(respBody)))
		return 0
	}
	fmt.Fprintf(stdout, "%s\n", strings.TrimSpace(string(respBody)))
	return 0
}

func runStatusCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", strings.TrimSpace(os.Getenv(remoteEndpointEnv)), "remote knote server base URL (default KNOTE_ENDPOINT)")
	token := fs.String("token", strings.TrimSpace(os.Getenv(remoteTokenEnv)), "optional bearer JWT token for remote scope details (default KNOTE_TOKEN)")
	workspaceFlag := fs.String("workspace", ".", "legacy local workspace path")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if strings.TrimSpace(*endpoint) != "" {
		client, err := newRemoteClient(*endpoint, *token, defaultRemoteTimeout, false)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		ctx, cancel := context.WithTimeout(context.Background(), defaultRemoteTimeout)
		defer cancel()
		_, rawHealth, err := client.do(ctx, http.MethodGet, "/healthz", nil, "", nil, nil)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		var health struct {
			Status          string `json:"status"`
			Backend         string `json:"backend"`
			ProjectionReady bool   `json:"projection_ready"`
		}
		if err := json.Unmarshal(rawHealth, &health); err != nil {
			fmt.Fprintf(stderr, "decode healthz: %v\n", err)
			return 1
		}
		report := struct {
			Endpoint          string `json:"endpoint"`
			Status            string `json:"status"`
			Backend           string `json:"backend"`
			ProjectionReady   bool   `json:"projection_ready"`
			TenantID          string `json:"tenant_id,omitempty"`
			KnowledgeBaseID   string `json:"knowledge_base_id,omitempty"`
			ProjectionVersion string `json:"projection_version,omitempty"`
			RevisionEpoch     uint64 `json:"revision_epoch,omitempty"`
			CacheEpoch        uint64 `json:"cache_epoch,omitempty"`
		}{
			Endpoint:        client.baseURL,
			Status:          health.Status,
			Backend:         health.Backend,
			ProjectionReady: health.ProjectionReady,
		}
		if client.token != "" {
			var scopeStatus struct {
				TenantID          string `json:"tenant_id"`
				KnowledgeBaseID   string `json:"knowledge_base_id"`
				ProjectionVersion string `json:"projection_version"`
				RevisionEpoch     uint64 `json:"revision_epoch"`
				CacheEpoch        uint64 `json:"cache_epoch"`
			}
			if err := client.callMCPTool(ctx, "knote_scope_status", map[string]any{}, &scopeStatus); err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			report.TenantID = scopeStatus.TenantID
			report.KnowledgeBaseID = scopeStatus.KnowledgeBaseID
			report.ProjectionVersion = scopeStatus.ProjectionVersion
			report.RevisionEpoch = scopeStatus.RevisionEpoch
			report.CacheEpoch = scopeStatus.CacheEpoch
		}
		if *jsonOut {
			return writeCLIJSON(stdout, stderr, report)
		}
		fmt.Fprintf(stdout, "endpoint=%s status=%s backend=%s projection_ready=%t kb=%s projection=%s\n",
			report.Endpoint, report.Status, report.Backend, report.ProjectionReady, report.KnowledgeBaseID, report.ProjectionVersion)
		return 0
	}

	workspace, err := filepath.Abs(*workspaceFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	ctx := context.Background()
	store := local.New(workspace)
	loader, err := authorized.NewBundleEvidenceLoader(store)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	type cliStatusReport struct {
		Workspace         string `json:"workspace"`
		ProjectionReady   bool   `json:"projection_ready"`
		TenantID          string `json:"tenant_id,omitempty"`
		KnowledgeBaseID   string `json:"knowledge_base_id,omitempty"`
		ProjectionVersion string `json:"projection_version,omitempty"`
		ACLWatermark      string `json:"acl_watermark,omitempty"`
		GitAvailable      bool   `json:"git_available"`
		GitBranch         string `json:"git_branch,omitempty"`
		GitDirty          bool   `json:"git_dirty"`
	}
	report := cliStatusReport{Workspace: workspace}
	if scope, scopeErr := loader.CurrentAuthorizationScope(ctx); scopeErr == nil {
		report.ProjectionReady = true
		report.TenantID = scope.TenantID
		report.KnowledgeBaseID = scope.KnowledgeBaseID
		report.ProjectionVersion = scope.ProjectionVersion
		report.ACLWatermark = scope.ACLWatermark
	}
	if gitStatus, gitErr := store.Status(ctx); gitErr == nil {
		report.GitAvailable = true
		report.GitBranch = gitStatus.Branch
		report.GitDirty = gitStatus.Dirty
	}

	if *jsonOut {
		return writeCLIJSON(stdout, stderr, report)
	}
	fmt.Fprintf(stdout, "workspace=%s projection_ready=%t projection=%s kb=%s git_available=%t branch=%s dirty=%t\n",
		report.Workspace, report.ProjectionReady, report.ProjectionVersion, report.KnowledgeBaseID,
		report.GitAvailable, report.GitBranch, report.GitDirty)
	return 0
}

func writeCLIJSON(stdout, stderr io.Writer, value any) int {
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	_, _ = fmt.Fprintln(stdout, string(encoded))
	return 0
}
