package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/gateway"
)

func TestCLIVersionAndUnknownCommandCompatibility(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := runCLI([]string{"--version"}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("--version exit code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "version=") || !strings.Contains(stdout.String(), "commit=") {
		t.Fatalf("unexpected --version output: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"version"}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("version exit code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "version=") {
		t.Fatalf("unexpected version output: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runCLI(nil, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("empty args exit code=%d stderr=%s", code, stderr.String())
	}
	usage := stdout.String()
	for _, want := range []string{"knote serve", "knote doc", "knote perm", "knote sync", "knote retrieve", "knote status", "knote revoke"} {
		if !strings.Contains(usage, want) {
			t.Fatalf("usage missing %q:\n%s", want, usage)
		}
	}
	for _, removed := range []string{"knote tui", "knote build", "knote reconcile", "knote acl"} {
		if strings.Contains(usage, removed) {
			t.Fatalf("usage still advertises removed command %q:\n%s", removed, usage)
		}
	}

	for _, removed := range []string{"tui", "build", "reconcile", "acl", "does-not-exist"} {
		stdout.Reset()
		stderr.Reset()
		if code := runCLI([]string{removed}, strings.NewReader(""), &stdout, &stderr); code != 2 {
			t.Fatalf("removed/unknown command %q exit code=%d, want 2", removed, code)
		}
		if !strings.Contains(stderr.String(), "unknown command") {
			t.Fatalf("expected unknown command message for %q, got %q", removed, stderr.String())
		}
	}
}

func TestPermissionedFixturePrincipalAndTelemetryPathValidation(t *testing.T) {
	clearKnoteEnv(t)

	principal, err := permissionedFixturePrincipal()
	if err != nil || principal != "alice" {
		t.Fatalf("default principal = %q, %v; want alice", principal, err)
	}
	t.Setenv(permissionedPrincipalEnv, "bob")
	principal, err = permissionedFixturePrincipal()
	if err != nil || principal != "bob" {
		t.Fatalf("configured principal = %q, %v; want bob", principal, err)
	}
	t.Setenv(permissionedPrincipalEnv, "mallory")
	if _, err := permissionedFixturePrincipal(); err == nil || !strings.Contains(err.Error(), permissionedPrincipalEnv) {
		t.Fatalf("unknown principal should fail closed, got %v", err)
	}

	absTelemetry := filepath.Join(t.TempDir(), "telemetry.jsonl")
	t.Setenv(permissionedTelemetryPathEnv, absTelemetry)
	gotPath, err := optionalPermissionedTelemetryPath()
	if err != nil || gotPath != absTelemetry {
		t.Fatalf("absolute telemetry path = (%q, %v), want (%q, nil)", gotPath, err, absTelemetry)
	}
	t.Setenv(permissionedTelemetryPathEnv, "relative/telemetry.jsonl")
	if _, err := optionalPermissionedTelemetryPath(); err == nil || !strings.Contains(err.Error(), permissionedTelemetryPathEnv) {
		t.Fatalf("relative telemetry path should fail closed, got %v", err)
	}

	// Offline fake retrieve smoke check remains available without a server.
	t.Setenv(permissionedPrincipalEnv, "alice")
	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"retrieve", "--fake", "--query", "policy", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("retrieve --fake failed code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"evidence_only"`) {
		t.Fatalf("unexpected retrieve --fake output: %s", out.String())
	}
}

func TestCLIRevokeBySourceAndResource(t *testing.T) {
	clearKnoteEnv(t)
	const adminSecret = "test-cli-source-revoke-token"
	t.Setenv(adminTokenEnv, adminSecret)

	var gotReq struct {
		ResourceIDs []string `json:"resource_ids"`
		SourcePaths []string `json:"source_paths"`
		Retire      bool     `json:"retire"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+adminSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
			t.Errorf("decode revoke body: %v", err)
		}
		_, _ = w.Write([]byte(`{"revision_epoch":2,"cache_epoch":2,"revoked_count":5,"retired":true}`))
	}))
	defer srv.Close()

	var out, errBuf bytes.Buffer
	// Invalid path traversal fails fast with exit code 2.
	if code := runCLI([]string{"revoke", "--endpoint", srv.URL, "--source", "../secret"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("invalid --source code = %d, want 2", code)
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"revoke", "--endpoint", srv.URL, "--source", "eng,sources/eng/secret.md", "--retire", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("revoke --source failed code=%d stderr=%s", code, errBuf.String())
	}
	if !gotReq.Retire || len(gotReq.SourcePaths) != 2 || gotReq.SourcePaths[0] != "sources/eng" || gotReq.SourcePaths[1] != "sources/eng/secret.md" {
		t.Fatalf("unexpected --source revoke payload: %+v", gotReq)
	}
}

func TestServeOnlineDataDirBootstrapAdminAndReadOnly(t *testing.T) {
	clearKnoteEnv(t)

	const (
		storeID   = "01GAHCE4YVKPQEKZQHT2R89MQS"
		modelID   = "01GAHCE4YVKPQEKZQHT2R89MQV"
		jwtSecret = "knote-serve-online-test-secret-32-bytes"
	)
	localFGA, err := authz.NewLocalAuthorizer(modelID, nil)
	if err != nil {
		t.Fatal(err)
	}
	fgaSrv := newInMemoryOpenFGAHTTPServer(t, storeID, modelID, localFGA)
	defer fgaSrv.Close()

	t.Setenv(openFGAEndpointEnv, fgaSrv.URL)
	t.Setenv(openFGAStoreIDEnv, storeID)
	t.Setenv(openFGAModelIDEnv, modelID)
	t.Setenv(authz.APITokenEnv, "test-openfga-token")
	t.Setenv(mcpJWTSecretEnv, jwtSecret)

	// Missing storage flags fail closed.
	emptyOpts, code, err := parseServeFlags(nil, io.Discard)
	if err != nil || code != 0 {
		t.Fatalf("parseServeFlags(nil) = (%d, %v)", code, err)
	}
	if _, err := buildServeRuntime(context.Background(), emptyOpts); err == nil || !strings.Contains(err.Error(), "--data-dir") {
		t.Fatalf("expected missing storage flags error, got %v", err)
	}

	// Verify invalid KNOTE_READ_ONLY rejection.
	t.Setenv(readOnlyEnv, "not-a-bool")
	if _, code, err := parseServeFlags(nil, io.Discard); err == nil || code != 2 {
		t.Fatalf("invalid KNOTE_READ_ONLY = (code=%d, err=%v), want code=2", code, err)
	}
	t.Setenv(readOnlyEnv, "")

	dataDir := t.TempDir()
	opts, code, err := parseServeFlags([]string{
		"--data-dir", dataDir,
		"--tenant", "acme-tenant",
		"--kb", "EngKB",
		"--org", "acme",
		"--bootstrap-admin", "alice",
	}, io.Discard)
	if err != nil || code != 0 {
		t.Fatalf("parseServeFlags failed code=%d err=%v", code, err)
	}

	ctx := context.Background()
	rt, err := buildServeRuntime(ctx, opts)
	if err != nil {
		t.Fatalf("buildServeRuntime online data-dir: %v", err)
	}
	srv := httptest.NewServer(rt.HTTPHandler)

	aliceTok, err := gateway.SignHS256Token([]byte(jwtSecret), gateway.JWTClaims{
		Subject:           "alice",
		IdentityWatermark: "wm_alice",
		ExpiresAt:         time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Bootstrapped org admin alice creates a document via HTTP PUT.
	putReq, err := http.NewRequest(http.MethodPut, srv.URL+"/v1/documents/eng/welcome.md",
		strings.NewReader("# Welcome\n\nONLINE_DATADIR_BOOTSTRAP_CANARY.\n"))
	if err != nil {
		t.Fatal(err)
	}
	putReq.Header.Set("Authorization", "Bearer "+aliceTok)
	putReq.Header.Set("Content-Type", "text/markdown")
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil {
		t.Fatal(err)
	}
	putBody, _ := io.ReadAll(putResp.Body)
	putResp.Body.Close()
	if putResp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT welcome.md status=%d body=%s", putResp.StatusCode, putBody)
	}

	// 2. Immediately retrieve via MCP knote_retrieve_evidence.
	mcpPayload := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"knote_retrieve_evidence","arguments":{"query":"ONLINE_DATADIR_BOOTSTRAP_CANARY"}}}`
	mcpReq, err := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(mcpPayload))
	if err != nil {
		t.Fatal(err)
	}
	mcpReq.Header.Set("Authorization", "Bearer "+aliceTok)
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpResp, err := http.DefaultClient.Do(mcpReq)
	if err != nil {
		t.Fatal(err)
	}
	mcpBody, _ := io.ReadAll(mcpResp.Body)
	mcpResp.Body.Close()
	if mcpResp.StatusCode != http.StatusOK || !strings.Contains(string(mcpBody), "ONLINE_DATADIR_BOOTSTRAP_CANARY") {
		t.Fatalf("MCP retrieve status=%d body=%s", mcpResp.StatusCode, mcpBody)
	}
	srv.Close()
	if err := rt.Close(); err != nil {
		t.Fatalf("rt.Close: %v", err)
	}

	// 3. Restart against the SAME --data-dir with --bootstrap-admin alice + --read-only.
	optsRO := opts
	optsRO.ReadOnly = true
	rt2, err := buildServeRuntime(ctx, optsRO)
	if err != nil {
		t.Fatalf("buildServeRuntime restart read-only: %v", err)
	}
	defer func() { _ = rt2.Close() }()
	srv2 := httptest.NewServer(rt2.HTTPHandler)
	defer srv2.Close()

	getReq, _ := http.NewRequest(http.MethodGet, srv2.URL+"/v1/documents/eng/welcome.md", nil)
	getReq.Header.Set("Authorization", "Bearer "+aliceTok)
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	getBody, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || !strings.Contains(string(getBody), "ONLINE_DATADIR_BOOTSTRAP_CANARY") {
		t.Fatalf("restarted GET status=%d body=%s", getResp.StatusCode, getBody)
	}

	roPutReq, _ := http.NewRequest(http.MethodPut, srv2.URL+"/v1/documents/eng/blocked.md", strings.NewReader("# Blocked\n"))
	roPutReq.Header.Set("Authorization", "Bearer "+aliceTok)
	roPutReq.Header.Set("Content-Type", "text/markdown")
	roPutResp, err := http.DefaultClient.Do(roPutReq)
	if err != nil {
		t.Fatal(err)
	}
	roPutResp.Body.Close()
	if roPutResp.StatusCode != http.StatusForbidden {
		t.Fatalf("read-only PUT status=%d, want 403", roPutResp.StatusCode)
	}
}

func TestCLIRemoteDocPermSyncRetrieveAndStatusEndToEnd(t *testing.T) {
	clearKnoteEnv(t)

	const (
		storeID   = "01GAHCE4YVKPQEKZQHT2R89MQS"
		modelID   = "01GAHCE4YVKPQEKZQHT2R89MQV"
		jwtSecret = "knote-remote-cli-e2e-test-secret-32-bytes"
	)
	localFGA, err := authz.NewLocalAuthorizer(modelID, nil)
	if err != nil {
		t.Fatal(err)
	}
	fgaSrv := newInMemoryOpenFGAHTTPServer(t, storeID, modelID, localFGA)
	defer fgaSrv.Close()

	t.Setenv(openFGAEndpointEnv, fgaSrv.URL)
	t.Setenv(openFGAStoreIDEnv, storeID)
	t.Setenv(openFGAModelIDEnv, modelID)
	t.Setenv(authz.APITokenEnv, "test-openfga-token")
	t.Setenv(mcpJWTSecretEnv, jwtSecret)

	dataDir := t.TempDir()
	opts, code, err := parseServeFlags([]string{
		"--data-dir", dataDir,
		"--tenant", "acme-tenant",
		"--kb", "EngKB",
		"--org", "acme",
		"--bootstrap-admin", "root",
	}, io.Discard)
	if err != nil || code != 0 {
		t.Fatalf("parseServeFlags code=%d err=%v", code, err)
	}
	rt, err := buildServeRuntime(context.Background(), opts)
	if err != nil {
		t.Fatalf("buildServeRuntime: %v", err)
	}
	defer func() { _ = rt.Close() }()
	srv := httptest.NewServer(rt.HTTPHandler)
	defer srv.Close()

	sign := func(sub string) string {
		tok, err := gateway.SignHS256Token([]byte(jwtSecret), gateway.JWTClaims{
			Subject:           sub,
			IdentityWatermark: "wm_" + sub,
			ExpiresAt:         time.Now().Add(time.Hour).Unix(),
		})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	rootTok := sign("root")
	aliceTok := sign("alice")

	runRemote := func(tok string, args ...string) (int, string, string) {
		t.Helper()
		full := append(append([]string{}, args...), "--endpoint", srv.URL, "--token", tok)
		var out, errBuf bytes.Buffer
		c := runCLI(full, strings.NewReader(""), &out, &errBuf)
		return c, out.String(), errBuf.String()
	}

	// 1. knote perm: root creates group:eng, adds alice, grants org member & eng folder editor.
	if c, _, e := runRemote(rootTok, "perm", "grant", "--type", "group", "--target", "eng", "--relation", "member", "--subject", "user:alice", "--json"); c != 0 {
		t.Fatalf("perm grant group member code=%d err=%s", c, e)
	}
	if c, _, e := runRemote(rootTok, "perm", "grant", "--type", "organization", "--relation", "member", "--subject", "group:eng#member", "--json"); c != 0 {
		t.Fatalf("perm grant org member code=%d err=%s", c, e)
	}
	if c, _, e := runRemote(rootTok, "perm", "grant", "--type", "folder", "--target", "eng", "--relation", "editor", "--subject", "group:eng#member", "--json"); c != 0 {
		t.Fatalf("perm grant folder editor code=%d err=%s", c, e)
	}
	if c, _, e := runRemote(rootTok, "perm", "restrict", "--type", "folder", "--target", "hr", "--json"); c != 0 {
		t.Fatalf("perm restrict hr code=%d err=%s", c, e)
	}
	if c, out, e := runRemote(rootTok, "perm", "get", "--type", "folder", "--target", "hr", "--json"); c != 0 || !strings.Contains(out, `"restricted": true`) {
		t.Fatalf("perm get hr code=%d out=%s err=%s", c, out, e)
	}

	// 2. knote sync: sync local directory into eng/ twice (2nd run unchanged), then delete extra.
	syncDir := t.TempDir()
	mustWriteCLIFile(t, filepath.Join(syncDir, "arch.md"), "# Architecture\n\n## Core\n\nREMOTE_SYNC_ARCH_CANARY.\n")
	mustWriteCLIFile(t, filepath.Join(syncDir, "sub", "guide.md"), "# Guide\n\nSee [[arch]].\n")

	c, out, e := runRemote(aliceTok, "sync", syncDir, "--prefix", "eng", "--json")
	if c != 0 {
		t.Fatalf("first sync code=%d err=%s", c, e)
	}
	var sync1 syncReport
	if err := json.Unmarshal([]byte(out), &sync1); err != nil {
		t.Fatalf("decode sync1: %v\n%s", err, out)
	}
	if len(sync1.Created) != 2 || len(sync1.Updated) != 0 || len(sync1.Unchanged) != 0 {
		t.Fatalf("unexpected sync1: %+v", sync1)
	}

	c, out, e = runRemote(aliceTok, "sync", syncDir, "--prefix", "eng", "--json")
	if c != 0 {
		t.Fatalf("second sync code=%d err=%s", c, e)
	}
	var sync2 syncReport
	if err := json.Unmarshal([]byte(out), &sync2); err != nil {
		t.Fatalf("decode sync2: %v\n%s", err, out)
	}
	if len(sync2.Unchanged) != 2 || len(sync2.Created) != 0 || len(sync2.Updated) != 0 {
		t.Fatalf("expected 2 unchanged on repeat sync, got %+v", sync2)
	}

	mustWriteCLIFile(t, filepath.Join(syncDir, "arch.md"), "# Architecture v2\n\n## Core\n\nREMOTE_SYNC_ARCH_CANARY_V2.\n")
	if err := os.Remove(filepath.Join(syncDir, "sub", "guide.md")); err != nil {
		t.Fatal(err)
	}
	c, out, e = runRemote(aliceTok, "sync", syncDir, "--prefix", "eng", "--delete", "--json")
	if c != 0 {
		t.Fatalf("delete sync code=%d err=%s", c, e)
	}
	var sync3 syncReport
	if err := json.Unmarshal([]byte(out), &sync3); err != nil {
		t.Fatalf("decode sync3: %v\n%s", err, out)
	}
	if len(sync3.Updated) != 1 || len(sync3.Deleted) != 1 {
		t.Fatalf("unexpected sync3: %+v", sync3)
	}

	// 3. knote doc list / get / put / mv / rm.
	c, out, e = runRemote(aliceTok, "doc", "list", "--prefix", "eng", "--json")
	if c != 0 || !strings.Contains(out, "eng/arch.md") {
		t.Fatalf("doc list code=%d out=%s err=%s", c, out, e)
	}
	c, out, e = runRemote(aliceTok, "doc", "get", "eng/arch.md", "--heading", "Core")
	if c != 0 || !strings.Contains(out, "REMOTE_SYNC_ARCH_CANARY_V2") {
		t.Fatalf("doc get heading code=%d out=%q err=%s", c, out, e)
	}
	c, out, e = runRemote(aliceTok, "doc", "put", "eng/new.md", "--content", "# New\n\nCLI_PUT_BODY.\n", "--create-only", "--json")
	if c != 0 {
		t.Fatalf("doc put code=%d err=%s", c, e)
	}
	var putOut struct {
		ETag string `json:"etag"`
	}
	if err := json.Unmarshal([]byte(out), &putOut); err != nil || putOut.ETag == "" {
		t.Fatalf("decode doc put: %v out=%s", err, out)
	}
	c, out, e = runRemote(aliceTok, "doc", "mv", "eng/new.md", "eng/renamed.md", "--if-match", putOut.ETag, "--json")
	if c != 0 || !strings.Contains(out, "eng/renamed.md") {
		t.Fatalf("doc mv code=%d out=%s err=%s", c, out, e)
	}
	c, _, e = runRemote(aliceTok, "doc", "rm", "eng/renamed.md", "--json")
	if c != 0 {
		t.Fatalf("doc rm code=%d err=%s", c, e)
	}

	// 4. Remote knote retrieve --endpoint and knote status --endpoint.
	c, out, e = runRemote(aliceTok, "retrieve", "--query", "REMOTE_SYNC_ARCH_CANARY_V2", "--json")
	if c != 0 || !strings.Contains(out, "REMOTE_SYNC_ARCH_CANARY_V2") {
		t.Fatalf("remote retrieve code=%d out=%s err=%s", c, out, e)
	}
	c, out, e = runRemote(aliceTok, "status", "--json")
	if c != 0 || !strings.Contains(out, `"projection_ready": true`) || !strings.Contains(out, `"knowledge_base_id": "EngKB"`) {
		t.Fatalf("remote status code=%d out=%s err=%s", c, out, e)
	}
}

func newInMemoryOpenFGAHTTPServer(t *testing.T, storeID, modelID string, localFGA *authz.LocalAuthorizer) *httptest.Server {
	t.Helper()
	prefix := "/stores/" + storeID
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case prefix + "/write":
			var req struct {
				AuthorizationModelID string `json:"authorization_model_id"`
				Writes               *struct {
					TupleKeys []struct {
						User     string `json:"user"`
						Relation string `json:"relation"`
						Object   string `json:"object"`
					} `json:"tuple_keys"`
				} `json:"writes"`
				Deletes *struct {
					TupleKeys []struct {
						User     string `json:"user"`
						Relation string `json:"relation"`
						Object   string `json:"object"`
					} `json:"tuple_keys"`
				} `json:"deletes"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var tw authz.TupleWriteRequest
			tw.StoreID = storeID
			tw.AuthorizationModelID = req.AuthorizationModelID
			if req.Writes != nil {
				for _, tk := range req.Writes.TupleKeys {
					tw.Writes = append(tw.Writes, authz.Tuple{User: tk.User, Relation: tk.Relation, Object: tk.Object})
				}
			}
			if req.Deletes != nil {
				for _, tk := range req.Deletes.TupleKeys {
					tw.Deletes = append(tw.Deletes, authz.Tuple{User: tk.User, Relation: tk.Relation, Object: tk.Object})
				}
			}
			if err := localFGA.ApplyTupleChanges(r.Context(), tw); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{}`))

		case prefix + "/check":
			var req struct {
				AuthorizationModelID string `json:"authorization_model_id"`
				TupleKey             struct {
					User     string `json:"user"`
					Relation string `json:"relation"`
					Object   string `json:"object"`
				} `json:"tuple_key"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			dec, err := localFGA.Check(r.Context(), authz.CheckRequest{
				User:                 req.TupleKey.User,
				Relation:             req.TupleKey.Relation,
				Object:               req.TupleKey.Object,
				AuthorizationModelID: req.AuthorizationModelID,
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Openfga-Authorization-Model-Id", modelID)
			_ = json.NewEncoder(w).Encode(map[string]any{"allowed": dec.Allowed})

		case prefix + "/batch-check":
			var req struct {
				AuthorizationModelID string `json:"authorization_model_id"`
				Checks               []struct {
					CorrelationID string `json:"correlation_id"`
					TupleKey      struct {
						User     string `json:"user"`
						Relation string `json:"relation"`
						Object   string `json:"object"`
					} `json:"tuple_key"`
				} `json:"checks"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			items := make([]authz.BatchCheckItem, len(req.Checks))
			for i, c := range req.Checks {
				items[i] = authz.BatchCheckItem{
					CorrelationID: c.CorrelationID,
					User:          c.TupleKey.User,
					Relation:      c.TupleKey.Relation,
					Object:        c.TupleKey.Object,
				}
			}
			decs, err := localFGA.BatchCheck(r.Context(), authz.BatchCheckRequest{
				AuthorizationModelID: req.AuthorizationModelID,
				Checks:               items,
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			resMap := make(map[string]any, len(decs))
			for _, d := range decs {
				resMap[d.CorrelationID] = map[string]any{"allowed": d.Allowed}
			}
			w.Header().Set("Openfga-Authorization-Model-Id", modelID)
			_ = json.NewEncoder(w).Encode(map[string]any{"result": resMap})

		case prefix + "/list-objects":
			var req struct {
				AuthorizationModelID string `json:"authorization_model_id"`
				Type                 string `json:"type"`
				Relation             string `json:"relation"`
				User                 string `json:"user"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			res, err := localFGA.ListObjects(r.Context(), authz.ListObjectsRequest{
				User:                 req.User,
				Relation:             req.Relation,
				Type:                 req.Type,
				AuthorizationModelID: req.AuthorizationModelID,
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Openfga-Authorization-Model-Id", modelID)
			_ = json.NewEncoder(w).Encode(map[string]any{"objects": res.Objects})

		default:
			http.NotFound(w, r)
		}
	}))
}

func mustWriteCLIFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func clearKnoteEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		permissionedFakeEnv,
		permissionedPrincipalEnv,
		permissionedIdentityWatermarkEnv,
		openFGAEndpointEnv,
		openFGAStoreIDEnv,
		openFGAModelIDEnv,
		openFGATimeoutEnv,
		openFGAConsistencyEnv,
		permissionedTelemetryPathEnv,
		mcpJWTSecretEnv,
		mcpJWKSURLEnv,
		mcpJWTIssuerEnv,
		mcpJWTAudienceEnv,
		adminTokenEnv,
		adminAuditPathEnv,
		metricsTokenEnv,
		clusterStatePathEnv,
		clusterRedisURLEnv,
		clusterKeyPrefixEnv,
		clusterSyncIntervalEnv,
		embeddingEndpointEnv,
		embeddingModelEnv,
		embeddingAPIKeyEnv,
		embeddingTimeoutEnv,
		embeddingBatchSizeEnv,
		dataDirEnv,
		dbURLEnv,
		objectStoreEnv,
		tenantIDEnv,
		kbIDEnv,
		orgIDEnv,
		bootstrapAdminEnv,
		readOnlyEnv,
		remoteEndpointEnv,
		remoteTokenEnv,
		authz.APITokenEnv,
	} {
		t.Setenv(name, "")
	}
}
