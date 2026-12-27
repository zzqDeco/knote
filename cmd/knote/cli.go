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
	"strings"
	"time"

	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/knowledge/authorized/fixture"
	"github.com/zzqDeco/knote/internal/knowledge/primitive"
	"github.com/zzqDeco/knote/internal/protocol"
)

func runRetrieveCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("retrieve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", strings.TrimSpace(os.Getenv(remoteEndpointEnv)), "remote knote server base URL (default KNOTE_ENDPOINT or http://127.0.0.1:8090)")
	token := fs.String("token", strings.TrimSpace(os.Getenv(remoteTokenEnv)), "bearer JWT token for remote server (default KNOTE_TOKEN)")
	kb := fs.String("kb", "", "optional target knowledge base ID (default KNOTE_KB)")
	query := fs.String("query", "", "retrieval query")
	fakeFlag := fs.Bool("fake", false, "run against built-in deterministic fake fixture")
	includePaths := fs.Bool("include-paths", false, "include graph traversal paths")
	topK := fs.Int("top-k", 0, "optional max number of primary evidence items (clamped to server limit)")
	pathPrefix := fs.String("path-prefix", "", "optional source path/folder prefix filter")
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
	if !fake {
		client, err := newRemoteClient(*endpoint, *token, defaultRemoteTimeout, true)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		client.kb = resolveKBFlag(*kb)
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
	res, err := app.Service.RetrieveEvidence(context.Background(), protocol.QueryRequest{
		Question:      *query,
		Authorization: fixture.Authorization(principal, "cli_retrieve"),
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

func runRevokeCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("revoke", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", "http://127.0.0.1:8090", "knote serve base URL")
	kb := fs.String("kb", "", "optional target knowledge base ID (default KNOTE_KB)")
	resourcesRaw := fs.String("resource", "", "comma-separated resource_ids to revoke")
	sourcesRaw := fs.String("source", "", "comma-separated source file paths or folder prefixes to revoke")
	retire := fs.Bool("retire", false, "globally retire resources in addition to cache epoch invalidation")
	refresh := fs.Bool("refresh", false, "trigger /v1/admin/refresh instead of /v1/admin/revoke")
	reconcile := fs.Bool("reconcile", false, "trigger /v1/admin/reconcile to replay authoritative controlstore tuples into OpenFGA")
	prune := fs.Bool("prune", false, "with --reconcile, also delete OpenFGA tuples absent from controlstore")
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
	if *refresh && *reconcile {
		fmt.Fprintln(stderr, "--refresh and --reconcile cannot be combined")
		return 2
	}
	if *refresh {
		targetURL = baseURL + "/v1/admin/refresh"
	} else if *reconcile {
		targetURL = baseURL + "/v1/admin/reconcile"
		bodyBytes, err = json.Marshal(struct {
			Prune bool `json:"prune,omitempty"`
		}{Prune: *prune})
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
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
	if resolvedKB := resolveKBFlag(*kb); resolvedKB != "" {
		req.Header.Set("X-Knote-KB", resolvedKB)
	}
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

func runGCCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gc", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", strings.TrimSpace(os.Getenv(remoteEndpointEnv)), "knote serve base URL (default KNOTE_ENDPOINT or http://127.0.0.1:8090)")
	dryRun := fs.Bool("dry-run", false, "report orphan blobs without deleting them")
	minAge := fs.Duration("min-age", authorized.DefaultGCMinAge, "minimum blob age before orphan deletion (e.g. 1h, 15m, 0s)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *minAge < 0 {
		fmt.Fprintln(stderr, "--min-age must be non-negative")
		return 2
	}
	adminToken, err := requiredPermissionedEnv(adminTokenEnv)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	baseURL := strings.TrimRight(strings.TrimSpace(*endpoint), "/")
	if baseURL == "" {
		baseURL = defaultRemoteEndpoint
	}
	minAgeSecs := int64(*minAge / time.Second)
	bodyBytes, err := json.Marshal(struct {
		DryRun        bool   `json:"dry_run,omitempty"`
		MinAgeSeconds *int64 `json:"min_age_seconds"`
	}{
		DryRun:        *dryRun,
		MinAgeSeconds: &minAgeSecs,
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/admin/gc", bytes.NewReader(bodyBytes))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	req.Header.Set("Authorization", "Bearer "+adminToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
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
	var res authorized.BlobGCResult
	if err := json.Unmarshal(respBody, &res); err != nil {
		fmt.Fprintln(stdout, strings.TrimSpace(string(respBody)))
		return 0
	}
	fmt.Fprintf(stdout, "dry_run=%t scanned=%d recent_protected=%d orphans=%d deleted=%d reclaimed_bytes=%d\n",
		res.DryRun, res.ScannedBlobs, res.ProtectedRecentBlobs, res.OrphanBlobs, res.DeletedBlobs, res.ReclaimedBytes)
	return 0
}

func runStatusCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", strings.TrimSpace(os.Getenv(remoteEndpointEnv)), "remote knote server base URL (default KNOTE_ENDPOINT or http://127.0.0.1:8090)")
	token := fs.String("token", strings.TrimSpace(os.Getenv(remoteTokenEnv)), "optional bearer JWT token for remote scope details (default KNOTE_TOKEN)")
	kb := fs.String("kb", "", "optional target knowledge base ID (default KNOTE_KB)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	client, err := newRemoteClient(*endpoint, *token, defaultRemoteTimeout, false)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	client.kb = resolveKBFlag(*kb)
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

func writeCLIJSON(stdout, stderr io.Writer, value any) int {
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	_, _ = fmt.Fprintln(stdout, string(encoded))
	return 0
}
