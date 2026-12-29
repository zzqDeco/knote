//go:build !windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/gateway"
	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/protocol"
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

func TestServeOnlineMultiLinkCrossDocRetrievalWithinTraversalBudget(t *testing.T) {
	clearKnoteEnv(t)

	const (
		storeID   = "01GAHCE4YVKPQEKZQHT2R89MQS"
		modelID   = "01GAHCE4YVKPQEKZQHT2R89MQV"
		jwtSecret = "knote-multilink-budget-test-secret-32-bytes"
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
		"--rate-limit-rpm", "0",
	}, io.Discard)
	if err != nil || code != 0 {
		t.Fatalf("parseServeFlags failed code=%d err=%v", code, err)
	}
	rt, err := buildServeRuntime(context.Background(), opts)
	if err != nil {
		t.Fatalf("buildServeRuntime: %v", err)
	}
	defer func() { _ = rt.Close() }()
	srv := httptest.NewServer(rt.HTTPHandler)
	defer srv.Close()

	signTok := func(sub, wm string) string {
		tok, err := gateway.SignHS256Token([]byte(jwtSecret), gateway.JWTClaims{
			Subject:           sub,
			IdentityWatermark: wm,
			ExpiresAt:         time.Now().Add(time.Hour).Unix(),
		})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	rootTok := signTok("root", "wm_root")
	aliceTok := signTok("alice", "wm_alice")

	doJSON := func(method, url, tok string, body any) (int, []byte) {
		var rdr io.Reader
		if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			rdr = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, url, rdr)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}

	if st, b := doJSON(http.MethodPost, srv.URL+"/v1/permissions", rootTok, map[string]any{
		"target_type": "organization",
		"target":      "acme",
		"grants":      []map[string]string{{"relation": "member", "subject": "user:alice"}},
	}); st != http.StatusOK {
		t.Fatalf("grant org member status=%d body=%s", st, b)
	}
	if st, b := doJSON(http.MethodPost, srv.URL+"/v1/permissions", rootTok, map[string]any{
		"target_type": "folder",
		"target":      "eng",
		"grants":      []map[string]string{{"relation": "editor", "subject": "user:alice"}},
	}); st != http.StatusOK {
		t.Fatalf("grant eng editor status=%d body=%s", st, b)
	}
	if st, b := doJSON(http.MethodPost, srv.URL+"/v1/permissions", rootTok, map[string]any{
		"target_type": "folder",
		"target":      "eng/secret",
		"grants": []map[string]string{
			{"relation": "restricted", "subject": "user:*"},
			{"relation": "editor", "subject": "user:alice"},
		},
	}); st != http.StatusOK {
		t.Fatalf("restrict eng/secret status=%d body=%s", st, b)
	}

	const count = 24
	for i := 0; i < count; i++ {
		nextA := (i + 1) % count
		nextB := (i + 2) % count
		content := fmt.Sprintf(
			"---\ntitle: Service %02d\ndepends_on:\n  - eng/svc_%02d.md\n  - eng/svc_%02d.md\n---\n\n"+
				"# Service %02d\n\nShared architecture note with SHARED_ARCH_BUDGET_TOKEN. Links [[svc_%02d]] and [[svc_%02d]].\n",
			i, nextA, nextB, i, nextA, nextB,
		)
		if st, b := doJSON(http.MethodPut, fmt.Sprintf("%s/v1/documents/eng/svc_%02d.md", srv.URL, i), aliceTok, map[string]any{
			"content":     content,
			"create_only": true,
		}); st != http.StatusCreated {
			t.Fatalf("PUT svc_%02d.md status=%d body=%s", i, st, b)
		}
	}
	if st, b := doJSON(http.MethodPut, srv.URL+"/v1/documents/eng/secret/note.md", aliceTok, map[string]any{
		"content":     "# Secret Note\n\nSECRET_BUDGET_NEEDLE_42 and SHARED_ARCH_BUDGET_TOKEN.\n",
		"create_only": true,
	}); st != http.StatusCreated {
		t.Fatalf("PUT secret note status=%d body=%s", st, b)
	}

	// Verify broad multi-link query with include_paths=true does not trip traversal budget.
	for _, query := range []string{"SECRET_BUDGET_NEEDLE_42", "SHARED_ARCH_BUDGET_TOKEN"} {
		st, raw := doJSON(http.MethodPost, srv.URL+"/mcp", aliceTok, map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "knote_retrieve_evidence",
				"arguments": map[string]any{
					"query":         query,
					"include_paths": true,
				},
			},
		})
		if st != http.StatusOK {
			t.Fatalf("MCP retrieve %q HTTP %d: %s", query, st, raw)
		}
		var rpc struct {
			Result struct {
				IsError bool `json:"isError"`
			} `json:"result"`
		}
		if err := json.Unmarshal(raw, &rpc); err != nil {
			t.Fatalf("decode MCP response: %v", err)
		}
		if rpc.Result.IsError {
			t.Fatalf("MCP retrieve %q failed unexpectedly: %s", query, raw)
		}
		if query == "SECRET_BUDGET_NEEDLE_42" && !strings.Contains(string(raw), "SECRET_BUDGET_NEEDLE_42") {
			t.Fatalf("MCP retrieve %q missing needle: %s", query, raw)
		}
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
		case prefix + "/read":
			var req struct {
				TupleKey *struct {
					User     string `json:"user"`
					Relation string `json:"relation"`
					Object   string `json:"object"`
				} `json:"tuple_key"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			var filter authz.Tuple
			if req.TupleKey != nil {
				filter = authz.Tuple{
					User:     req.TupleKey.User,
					Relation: req.TupleKey.Relation,
					Object:   req.TupleKey.Object,
				}
			}
			tuples, err := localFGA.ReadTuples(r.Context(), storeID, filter)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			items := make([]map[string]any, 0, len(tuples))
			for _, tp := range tuples {
				items = append(items, map[string]any{
					"key": map[string]any{
						"user":     tp.User,
						"relation": tp.Relation,
						"object":   tp.Object,
					},
					"timestamp": time.Now().UTC().Format(time.RFC3339),
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tuples":             items,
				"continuation_token": "",
			})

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
		openFGAStoreNameEnv,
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
		embeddingMinScoreEnv,
		recallPluginEnv,
		recallPluginURLEnv,
		recallPluginIndexURLEnv,
		recallPluginModeEnv,
		recallPluginPolicyEnv,
		recallPluginTokenEnv,
		recallPluginTimeoutEnv,
		recallPluginCandidatesEnv,
		recallPluginAllowHTTPEnv,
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

func TestServeAutoBootstrapSelfHealAndAdminReconcile(t *testing.T) {
	clearKnoteEnv(t)

	const (
		storeID    = "01GAHCE4YVKPQEKZQHT2R89MQS"
		modelID    = "01GAHCE4YVKPQEKZQHT2R89MQV"
		jwtSecret  = "knote-auto-bootstrap-test-secret-32-bytes"
		adminToken = "knote-admin-reconcile-secret"
	)

	var (
		mu             sync.Mutex
		createdStore   string
		writtenModel   []byte
		currentLocal   *authz.LocalAuthorizer
		storeCreated   bool
	)
	resetFGA := func() {
		fga, err := authz.NewLocalAuthorizer(modelID, nil)
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		currentLocal = fga
		mu.Unlock()
	}
	resetFGA()

	fgaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		fga := currentLocal
		mu.Unlock()

		prefix := "/stores/" + storeID
		switch {
		case r.URL.Path == "/stores" && r.Method == http.MethodGet:
			mu.Lock()
			var stores []map[string]any
			if storeCreated {
				stores = append(stores, map[string]any{
					"id":         storeID,
					"name":       createdStore,
					"created_at": time.Now().UTC().Format(time.RFC3339),
					"updated_at": time.Now().UTC().Format(time.RFC3339),
				})
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"stores": stores, "continuation_token": ""})
		case r.URL.Path == "/stores" && r.Method == http.MethodPost:
			var body struct {
				Name string `json:"name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			createdStore = body.Name
			storeCreated = true
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":         storeID,
				"name":       body.Name,
				"created_at": time.Now().UTC().Format(time.RFC3339),
				"updated_at": time.Now().UTC().Format(time.RFC3339),
			})
		case r.URL.Path == prefix+"/authorization-models" && r.Method == http.MethodGet:
			mu.Lock()
			raw := writtenModel
			mu.Unlock()
			var models []map[string]any
			if len(raw) > 0 {
				var parsed map[string]any
				_ = json.Unmarshal(raw, &parsed)
				parsed["id"] = modelID
				models = append(models, parsed)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"authorization_models": models, "continuation_token": ""})
		case r.URL.Path == prefix+"/authorization-models" && r.Method == http.MethodPost:
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			writtenModel = raw
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"authorization_model_id": modelID})
		case r.URL.Path == prefix+"/read":
			var req struct {
				TupleKey *struct {
					User     string `json:"user"`
					Relation string `json:"relation"`
					Object   string `json:"object"`
				} `json:"tuple_key"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			var filter authz.Tuple
			if req.TupleKey != nil {
				filter = authz.Tuple{User: req.TupleKey.User, Relation: req.TupleKey.Relation, Object: req.TupleKey.Object}
			}
			tuples, err := fga.ReadTuples(r.Context(), storeID, filter)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			items := make([]map[string]any, 0, len(tuples))
			for _, tp := range tuples {
				items = append(items, map[string]any{
					"key":       map[string]any{"user": tp.User, "relation": tp.Relation, "object": tp.Object},
					"timestamp": time.Now().UTC().Format(time.RFC3339),
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"tuples": items, "continuation_token": ""})
		case r.URL.Path == prefix+"/write":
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
			_ = json.NewDecoder(r.Body).Decode(&req)
			tw := authz.TupleWriteRequest{StoreID: storeID, AuthorizationModelID: req.AuthorizationModelID}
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
			if err := fga.ApplyTupleChanges(r.Context(), tw); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{}`))
		case r.URL.Path == prefix+"/check":
			var req struct {
				AuthorizationModelID string `json:"authorization_model_id"`
				TupleKey             struct {
					User     string `json:"user"`
					Relation string `json:"relation"`
					Object   string `json:"object"`
				} `json:"tuple_key"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			dec, err := fga.Check(r.Context(), authz.CheckRequest{
				User: req.TupleKey.User, Relation: req.TupleKey.Relation, Object: req.TupleKey.Object,
				AuthorizationModelID: req.AuthorizationModelID,
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"allowed": dec.Allowed})
		default:
			http.NotFound(w, r)
		}
	}))
	defer fgaSrv.Close()

	// Note: KNOTE_OPENFGA_STORE_ID and KNOTE_OPENFGA_MODEL_ID are intentionally UNSET!
	t.Setenv(openFGAEndpointEnv, fgaSrv.URL)
	t.Setenv(authz.APITokenEnv, "test-openfga-token")
	t.Setenv(mcpJWTSecretEnv, jwtSecret)
	t.Setenv(adminTokenEnv, adminToken)

	dataDir := t.TempDir()
	opts, code, err := parseServeFlags([]string{
		"--data-dir", dataDir,
		"--tenant", "acme",
		"--kb", "EngKB",
		"--org", "acme",
		"--bootstrap-admin", "alice",
	}, io.Discard)
	if err != nil || code != 0 {
		t.Fatalf("parseServeFlags: code=%d err=%v", code, err)
	}

	// 1. First boot auto-creates store & uploads embedded model, then alice writes a doc.
	rt1, err := buildServeRuntime(context.Background(), opts)
	if err != nil {
		t.Fatalf("buildServeRuntime boot 1: %v", err)
	}
	srv1 := httptest.NewServer(rt1.HTTPHandler)
	aliceTok, err := gateway.SignHS256Token([]byte(jwtSecret), gateway.JWTClaims{
		Subject:           "alice",
		IdentityWatermark: "wm_alice",
		SessionID:         "sess_alice",
		ExpiresAt:         time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	putReq, _ := http.NewRequest(http.MethodPut, srv1.URL+"/v1/documents/eng/runbook.md", strings.NewReader("# Runbook\n\nAuto-bootstrap works.\n"))
	putReq.Header.Set("Authorization", "Bearer "+aliceTok)
	putReq.Header.Set("Content-Type", "text/markdown")
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil || putResp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT doc failed: resp=%v err=%v", putResp, err)
	}
	_ = putResp.Body.Close()
	srv1.Close()
	_ = rt1.Close()

	// 2. Simulate ephemeral OpenFGA memory restart: tuples wiped, store remains empty.
	resetFGA()

	// 3. Second boot detects missing KB tuple and automatically self-heals all tuples!
	rt2, err := buildServeRuntime(context.Background(), opts)
	if err != nil {
		t.Fatalf("buildServeRuntime boot 2: %v", err)
	}
	defer func() { _ = rt2.Close() }()
	srv2 := httptest.NewServer(rt2.HTTPHandler)
	defer srv2.Close()

	getReq, _ := http.NewRequest(http.MethodGet, srv2.URL+"/v1/documents/eng/runbook.md", nil)
	getReq.Header.Set("Authorization", "Bearer "+aliceTok)
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil || getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET doc after FGA wipe + restart failed: resp=%v err=%v", getResp, err)
	}
	_ = getResp.Body.Close()

	// 4. Test CLI `knote revoke --reconcile --prune --json` against /v1/admin/reconcile.
	var stdout, stderr bytes.Buffer
	exitCode := runCLI([]string{"revoke", "--endpoint", srv2.URL, "--reconcile", "--prune", "--json"}, nil, &stdout, &stderr)
	if exitCode != 0 {
		t.Fatalf("knote revoke --reconcile failed: code=%d stderr=%s", exitCode, stderr.String())
	}
	var recOut gateway.ReconcileResult
	if err := json.Unmarshal(stdout.Bytes(), &recOut); err != nil {
		t.Fatalf("decode reconcile output %q: %v", stdout.String(), err)
	}
	if recOut.AuthoritativeCount == 0 || recOut.WrittenCount != 0 || recOut.DeletedCount != 0 {
		t.Fatalf("unexpected reconcile result after clean heal: %+v", recOut)
	}

	// 5. Overwrite runbook.md: verify revision history protects v1 blob from GC,
	//    read & restore v1 via CLI, then delete an ephemeral doc and sweep its orphan blob.
	putReq2, _ := http.NewRequest(http.MethodPut, srv2.URL+"/v1/documents/eng/runbook.md", strings.NewReader("# Runbook v2\n\nUpdated body.\n"))
	putReq2.Header.Set("Authorization", "Bearer "+aliceTok)
	putReq2.Header.Set("Content-Type", "text/markdown")
	putResp2, err := http.DefaultClient.Do(putReq2)
	if err != nil || putResp2.StatusCode != http.StatusOK {
		t.Fatalf("PUT runbook v2 failed: resp=%v err=%v", putResp2, err)
	}
	_ = putResp2.Body.Close()

	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"doc", "history", "eng/runbook.md", "--endpoint", srv2.URL, "--token", aliceTok, "--json"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("knote doc history failed: code=%d stderr=%s", code, stderr.String())
	}
	var histOut struct {
		Revisions []struct {
			Revision  int64  `json:"revision"`
			Operation string `json:"operation"`
		} `json:"revisions"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &histOut); err != nil || len(histOut.Revisions) != 2 {
		t.Fatalf("decode doc history %q: err=%v len=%d", stdout.String(), err, len(histOut.Revisions))
	}
	v1Rev := histOut.Revisions[1].Revision

	// GC dry-run sees 0 orphans while v1 is protected by revision history.
	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"gc", "--endpoint", srv2.URL, "--dry-run", "--min-age", "0s", "--json"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("knote gc --dry-run (history protected) failed: code=%d stderr=%s", code, stderr.String())
	}
	var gcProtected struct {
		ScannedBlobs int `json:"scanned_blobs"`
		OrphanBlobs  int `json:"orphan_blobs"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &gcProtected); err != nil {
		t.Fatalf("decode gc protected output %q: %v", stdout.String(), err)
	}
	if gcProtected.ScannedBlobs != 2 || gcProtected.OrphanBlobs != 0 {
		t.Fatalf("expected v1 blob protected by revision history, got %+v", gcProtected)
	}

	// Read historical v1 and restore it as a new forward revision.
	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"doc", "get", "eng/runbook.md", "--revision", fmt.Sprintf("%d", v1Rev), "--endpoint", srv2.URL, "--token", aliceTok}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("knote doc get --revision failed: code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Auto-bootstrap works.") {
		t.Fatalf("expected v1 body from --revision %d, got:\n%s", v1Rev, stdout.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"doc", "restore", "eng/runbook.md", "--revision", fmt.Sprintf("%d", v1Rev), "--endpoint", srv2.URL, "--token", aliceTok}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("knote doc restore failed: code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "restored eng/runbook.md") {
		t.Fatalf("unexpected doc restore output: %q", stdout.String())
	}

	// Create and delete an ephemeral doc so its blob becomes a genuine orphan for GC.
	putEph, _ := http.NewRequest(http.MethodPut, srv2.URL+"/v1/documents/eng/ephemeral.md", strings.NewReader("# Ephemeral\n\nTemporary orphan body.\n"))
	putEph.Header.Set("Authorization", "Bearer "+aliceTok)
	putEph.Header.Set("Content-Type", "text/markdown")
	ephResp, err := http.DefaultClient.Do(putEph)
	if err != nil || ephResp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT ephemeral.md failed: resp=%v err=%v", ephResp, err)
	}
	_ = ephResp.Body.Close()
	delEph, _ := http.NewRequest(http.MethodDelete, srv2.URL+"/v1/documents/eng/ephemeral.md", nil)
	delEph.Header.Set("Authorization", "Bearer "+aliceTok)
	delResp, err := http.DefaultClient.Do(delEph)
	if err != nil || delResp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE ephemeral.md failed: resp=%v err=%v", delResp, err)
	}
	_ = delResp.Body.Close()

	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"gc", "--endpoint", srv2.URL, "--dry-run", "--min-age", "0s", "--json"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("knote gc --dry-run failed: code=%d stderr=%s", code, stderr.String())
	}
	var gcDry struct {
		DryRun       bool `json:"dry_run"`
		ScannedBlobs int  `json:"scanned_blobs"`
		OrphanBlobs  int  `json:"orphan_blobs"`
		DeletedBlobs int  `json:"deleted_blobs"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &gcDry); err != nil {
		t.Fatalf("decode gc dry-run output %q: %v", stdout.String(), err)
	}
	if !gcDry.DryRun || gcDry.ScannedBlobs != 3 || gcDry.OrphanBlobs != 1 || gcDry.DeletedBlobs != 0 {
		t.Fatalf("unexpected gc dry-run result: %+v", gcDry)
	}

	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"gc", "--endpoint", srv2.URL, "--min-age", "0s", "--json"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("knote gc failed: code=%d stderr=%s", code, stderr.String())
	}
	var gcRun struct {
		DryRun         bool  `json:"dry_run"`
		OrphanBlobs    int   `json:"orphan_blobs"`
		DeletedBlobs   int   `json:"deleted_blobs"`
		ReclaimedBytes int64 `json:"reclaimed_bytes"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &gcRun); err != nil {
		t.Fatalf("decode gc run output %q: %v", stdout.String(), err)
	}
	if gcRun.DryRun || gcRun.OrphanBlobs != 1 || gcRun.DeletedBlobs != 1 || gcRun.ReclaimedBytes <= 0 {
		t.Fatalf("unexpected gc run result: %+v", gcRun)
	}

	// 6. Test CLI `knote doc patch` in both --heading and --old/--new modes.
	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{
		"doc", "patch", "eng/runbook.md",
		"--endpoint", srv2.URL, "--token", aliceTok,
		"--heading", "Runbook", "--content", "Patched section body via CLI.", "--json",
	}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("knote doc patch --heading failed: code=%d stderr=%s", code, stderr.String())
	}
	var patchRes1 struct {
		ETag string `json:"etag"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &patchRes1); err != nil || patchRes1.ETag == "" {
		t.Fatalf("decode patch heading result %q: %v", stdout.String(), err)
	}

	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{
		"doc", "patch", "eng/runbook.md",
		"--endpoint", srv2.URL, "--token", aliceTok,
		"--old", "Patched section body via CLI.", "--new", "Patched final body via CLI.",
		"--if-match", patchRes1.ETag,
	}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("knote doc patch --old/--new failed: code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "patched eng/runbook.md") {
		t.Fatalf("unexpected patch text output: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"doc", "get", "eng/runbook.md", "--endpoint", srv2.URL, "--token", aliceTok}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("knote doc get after patch failed: code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Patched final body via CLI.") {
		t.Fatalf("patched content missing in doc get output:\n%s", stdout.String())
	}
}

func TestServeScheduledGCFlagsAndMetrics(t *testing.T) {
	var stderr bytes.Buffer
	opts, _, err := parseServeFlags([]string{"--data-dir", t.TempDir(), "--gc-interval", "30m", "--gc-min-age", "2h"}, &stderr)
	if err != nil {
		t.Fatalf("parseServeFlags valid gc flags: %v", err)
	}
	if opts.GCInterval != 30*time.Minute || opts.GCMinAge != 2*time.Hour {
		t.Fatalf("unexpected parsed gc flags: interval=%v minAge=%v", opts.GCInterval, opts.GCMinAge)
	}
	if _, code, err := parseServeFlags([]string{"--data-dir", t.TempDir(), "--gc-interval", "-1s"}, &stderr); err == nil || code != 2 {
		t.Fatalf("expected exit 2 on negative --gc-interval, got code=%d err=%v", code, err)
	}
	if _, code, err := parseServeFlags([]string{"--data-dir", t.TempDir(), "--gc-min-age", "-1s"}, &stderr); err == nil || code != 2 {
		t.Fatalf("expected exit 2 on negative --gc-min-age, got code=%d err=%v", code, err)
	}

	const (
		storeID = "01J00000000000000000000GCA"
		modelID = "01J00000000000000000000GCM"
		secret  = "test-scheduled-gc-jwt-secret-at-least-32-bytes"
	)
	localFGA, err := authz.NewLocalAuthorizer(modelID, nil)
	if err != nil {
		t.Fatal(err)
	}
	fgaSrv := newInMemoryOpenFGAHTTPServer(t, storeID, modelID, localFGA)
	t.Setenv("KNOTE_OPENFGA_ENDPOINT", fgaSrv.URL)
	t.Setenv("KNOTE_OPENFGA_API_TOKEN", "test-fga-token")
	t.Setenv("KNOTE_OPENFGA_STORE_ID", storeID)
	t.Setenv("KNOTE_OPENFGA_MODEL_ID", modelID)
	t.Setenv("KNOTE_MCP_JWT_SECRET", secret)

	rt, err := buildServeRuntime(context.Background(), serveOptions{
		DataDir:        t.TempDir(),
		TenantID:       "acme",
		KBID:           "GCKB",
		OrgID:          "acme",
		BootstrapAdmin: "alice",
		GCInterval:     25 * time.Millisecond,
		GCMinAge:       0,
	})
	if err != nil {
		t.Fatalf("buildServeRuntime: %v", err)
	}
	defer func() { _ = rt.Close() }()
	srv := httptest.NewServer(rt.HTTPHandler)
	defer srv.Close()

	aliceTok, err := gateway.SignHS256Token([]byte(secret), gateway.JWTClaims{
		Subject:           "alice",
		IdentityWatermark: "wm_alice_gc",
		SessionID:         "sess_alice_gc",
		ExpiresAt:         time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	putReq, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/documents/eng/temp.md", strings.NewReader("# Temp\n\nAuto-GC orphan body.\n"))
	putReq.Header.Set("Authorization", "Bearer "+aliceTok)
	putReq.Header.Set("Content-Type", "text/markdown")
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil || putResp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT temp.md failed: resp=%v err=%v", putResp, err)
	}
	_ = putResp.Body.Close()

	delReq, _ := http.NewRequest(http.MethodDelete, srv.URL+"/v1/documents/eng/temp.md", nil)
	delReq.Header.Set("Authorization", "Bearer "+aliceTok)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil || delResp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE temp.md failed: resp=%v err=%v", delResp, err)
	}
	_ = delResp.Body.Close()

	deadline := time.Now().Add(3 * time.Second)
	var lastMetrics string
	for time.Now().Before(deadline) {
		mResp, err := http.Get(srv.URL + "/metrics")
		if err == nil {
			body, _ := io.ReadAll(mResp.Body)
			_ = mResp.Body.Close()
			lastMetrics = string(body)
			if strings.Contains(lastMetrics, `knote_blob_gc_runs_total{mode="scheduled",outcome="ok"}`) &&
				strings.Contains(lastMetrics, "knote_blob_gc_deleted_blobs_total 1") &&
				strings.Contains(lastMetrics, "knote_outbox_pending 0") {
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("scheduled GC did not sweep orphan and emit metrics in time; last /metrics:\n%s", lastMetrics)
}

func TestRateLimitRetryDelay(t *testing.T) {
	now := time.Date(2026, 12, 27, 4, 0, 0, 0, time.UTC)
	cases := []struct {
		name    string
		header  string
		attempt int
		maxWait time.Duration
		want    time.Duration
	}{
		{name: "delta seconds", header: "12", attempt: 0, maxWait: 65 * time.Second, want: 12 * time.Second},
		{name: "delta zero clamps to min", header: "0", attempt: 0, maxWait: 65 * time.Second, want: 100 * time.Millisecond},
		{name: "delta large clamps to max", header: "120", attempt: 0, maxWait: 65 * time.Second, want: 65 * time.Second},
		{name: "http date future", header: now.Add(9 * time.Second).Format(http.TimeFormat), attempt: 0, maxWait: 65 * time.Second, want: 9 * time.Second},
		{name: "http date past clamps to min", header: now.Add(-5 * time.Second).Format(http.TimeFormat), attempt: 0, maxWait: 65 * time.Second, want: 100 * time.Millisecond},
		{name: "empty header exp backoff 0", header: "", attempt: 0, maxWait: 65 * time.Second, want: 1 * time.Second},
		{name: "empty header exp backoff 1", header: "", attempt: 1, maxWait: 65 * time.Second, want: 2 * time.Second},
		{name: "negative delta falls back", header: "-3", attempt: 2, maxWait: 65 * time.Second, want: 4 * time.Second},
		{name: "malformed header falls back and clamps", header: "not-a-delay", attempt: 10, maxWait: 30 * time.Second, want: 30 * time.Second},
		{name: "maxWait smaller than minWait", header: "0", attempt: 0, maxWait: 50 * time.Millisecond, want: 50 * time.Millisecond},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := rateLimitRetryDelay(tc.header, tc.attempt, now, tc.maxWait)
			if got != tc.want {
				t.Fatalf("rateLimitRetryDelay(%q, %d) = %v, want %v", tc.header, tc.attempt, got, tc.want)
			}
		})
	}
}

func TestSyncRetriesOnHTTP429WithRetryAfter(t *testing.T) {
	fixedNow := time.Date(2026, 12, 27, 4, 0, 0, 0, time.UTC)
	origSleep := remoteSleep
	origNow := remoteNow
	t.Cleanup(func() {
		remoteSleep = origSleep
		remoteNow = origNow
	})

	var mu sync.Mutex
	var sleeps []time.Duration
	remoteNow = func() time.Time { return fixedNow }
	remoteSleep = func(_ context.Context, d time.Duration) error {
		mu.Lock()
		sleeps = append(sleeps, d)
		mu.Unlock()
		return nil
	}

	syncDir := t.TempDir()
	newContent := "# New Doc\n\nSYNC_RETRY_CREATE_BODY.\n"
	updatedContent := "# Existing Doc v2\n\nSYNC_RETRY_UPDATE_BODY.\n"
	mustWriteCLIFile(t, filepath.Join(syncDir, "a_new.md"), newContent)
	mustWriteCLIFile(t, filepath.Join(syncDir, "b_existing.md"), updatedContent)

	var (
		getCalls    int
		createCalls int
		updateCalls int
		deleteCalls int
		retriedBody []byte
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/documents":
			getCalls++
			if getCalls == 1 {
				w.Header().Set("Retry-After", "7")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":"rate_limited"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(authorized.ListDocumentsResult{
				Documents: []authorized.DocumentSummary{
					{
						Path:          "eng/b_existing.md",
						ETag:          "etag-old",
						ContentDigest: string(protocol.NewContentDigest("# Existing Doc v1\n")),
					},
					{
						Path:          "eng/c_obsolete.md",
						ETag:          "etag-del",
						ContentDigest: string(protocol.NewContentDigest("# Obsolete\n")),
					},
				},
			})
		case r.Method == http.MethodPut && r.URL.Path == "/v1/documents/eng/a_new.md":
			body, _ := io.ReadAll(r.Body)
			createCalls++
			if createCalls == 1 {
				w.Header().Set("Retry-After", fixedNow.Add(5*time.Second).Format(http.TimeFormat))
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":"rate_limited"}`))
				return
			}
			retriedBody = body
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"path":"eng/a_new.md","etag":"etag-new"}`))
		case r.Method == http.MethodPut && r.URL.Path == "/v1/documents/eng/b_existing.md":
			updateCalls++
			if updateCalls == 1 {
				// No Retry-After header -> exponential backoff starting at 1s.
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":"rate_limited"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"path":"eng/b_existing.md","etag":"etag-v2"}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/documents/eng/c_obsolete.md":
			deleteCalls++
			if deleteCalls == 1 {
				w.Header().Set("Retry-After", "3")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":"rate_limited"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"deleted":true}`))
		default:
			http.Error(w, "unexpected request: "+r.Method+" "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	code := runSyncCommand([]string{
		syncDir,
		"--prefix", "eng",
		"--delete",
		"--endpoint", srv.URL,
		"--token", "test-tok",
		"--json",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("runSyncCommand failed: code=%d stderr=%s", code, stderr.String())
	}

	var report syncReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("decode syncReport: %v\n%s", err, stdout.String())
	}
	if len(report.Created) != 1 || report.Created[0] != "eng/a_new.md" ||
		len(report.Updated) != 1 || report.Updated[0] != "eng/b_existing.md" ||
		len(report.Deleted) != 1 || report.Deleted[0] != "eng/c_obsolete.md" ||
		report.RateLimitRetries != 4 {
		t.Fatalf("unexpected syncReport: %+v", report)
	}

	var createPayload struct {
		Content    string `json:"content"`
		CreateOnly bool   `json:"create_only"`
	}
	if err := json.Unmarshal(retriedBody, &createPayload); err != nil {
		t.Fatalf("decode retried PUT body %q: %v", string(retriedBody), err)
	}
	if !createPayload.CreateOnly || createPayload.Content != newContent {
		t.Fatalf("retried PUT payload corrupted: %+v", createPayload)
	}

	wantSleeps := []time.Duration{7 * time.Second, 5 * time.Second, 1 * time.Second, 3 * time.Second}
	if len(sleeps) != len(wantSleeps) {
		t.Fatalf("sleeps=%v, want %v", sleeps, wantSleeps)
	}
	for i := range wantSleeps {
		if sleeps[i] != wantSleeps[i] {
			t.Fatalf("sleeps[%d]=%v, want %v (full=%v)", i, sleeps[i], wantSleeps[i], sleeps)
		}
	}
}

func TestSyncRateLimitExhaustedAndNonRetryableErrors(t *testing.T) {
	origSleep := remoteSleep
	t.Cleanup(func() { remoteSleep = origSleep })

	syncDir := t.TempDir()
	mustWriteCLIFile(t, filepath.Join(syncDir, "doc.md"), "# Doc\n\nBody.\n")

	t.Run("exhausts retries on persistent 429", func(t *testing.T) {
		var sleeps []time.Duration
		remoteSleep = func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			return nil
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate_limited"}`))
		}))
		defer srv.Close()

		var stdout, stderr bytes.Buffer
		code := runSyncCommand([]string{syncDir, "--endpoint", srv.URL, "--token", "tok"}, &stdout, &stderr)
		if code == 0 {
			t.Fatal("expected non-zero exit when 429 retries are exhausted")
		}
		if !strings.Contains(stderr.String(), "HTTP 429") {
			t.Fatalf("expected HTTP 429 in stderr, got %q", stderr.String())
		}
		if len(sleeps) != defaultSyncRateLimitRetries {
			t.Fatalf("sleeps=%d, want %d", len(sleeps), defaultSyncRateLimitRetries)
		}
	})

	t.Run("does not retry non-429 status", func(t *testing.T) {
		var sleeps int
		remoteSleep = func(_ context.Context, _ time.Duration) error {
			sleeps++
			return nil
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
		}))
		defer srv.Close()

		var stdout, stderr bytes.Buffer
		code := runSyncCommand([]string{syncDir, "--endpoint", srv.URL, "--token", "tok"}, &stdout, &stderr)
		if code == 0 || sleeps != 0 || !strings.Contains(stderr.String(), "HTTP 403") {
			t.Fatalf("unexpected non-retryable result: code=%d sleeps=%d stderr=%q", code, sleeps, stderr.String())
		}
	})

	t.Run("aborts promptly on context cancel during backoff", func(t *testing.T) {
		remoteSleep = func(_ context.Context, _ time.Duration) error {
			return context.Canceled
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "10")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate_limited"}`))
		}))
		defer srv.Close()

		var stdout, stderr bytes.Buffer
		code := runSyncCommand([]string{syncDir, "--endpoint", srv.URL, "--token", "tok"}, &stdout, &stderr)
		if code == 0 || !strings.Contains(stderr.String(), "HTTP 429") || !strings.Contains(stderr.String(), "context canceled") {
			t.Fatalf("unexpected cancel result: code=%d stderr=%q", code, stderr.String())
		}
	})
}

func TestServeMultiKBIsolationDynamicCreateAndCLIRouting(t *testing.T) {
	const (
		storeID = "01J00000000000000000000MKB"
		modelID = "01J00000000000000000000MKM"
		secret  = "test-multi-kb-jwt-secret-at-least-32-bytes"
		admin   = "test-multi-kb-admin-secret"
	)
	localFGA, err := authz.NewLocalAuthorizer(modelID, nil)
	if err != nil {
		t.Fatal(err)
	}
	fgaSrv := newInMemoryOpenFGAHTTPServer(t, storeID, modelID, localFGA)
	t.Setenv("KNOTE_OPENFGA_ENDPOINT", fgaSrv.URL)
	t.Setenv("KNOTE_OPENFGA_API_TOKEN", "test-fga-token")
	t.Setenv("KNOTE_OPENFGA_STORE_ID", storeID)
	t.Setenv("KNOTE_OPENFGA_MODEL_ID", modelID)
	t.Setenv("KNOTE_MCP_JWT_SECRET", secret)
	t.Setenv("KNOTE_ADMIN_TOKEN", admin)

	dataDir := t.TempDir()
	dbFile := filepath.Join(dataDir, "control.json")
	objDir := filepath.Join(dataDir, "objects")

	// Wait: use a shared PostgreSQL-style single controlstore isn't needed if rt2
	// restarts or shares via same file; here test both direct multi-KB on rt1
	// and live lazy resolution on rt2 reading the same controlstore file.
	rt1, err := buildServeRuntime(context.Background(), serveOptions{
		DBURL:          dbFile,
		ObjectStore:    objDir,
		TenantID:       "acme",
		KBID:           "eng",
		AdditionalKBs:  "hr",
		OrgID:          "acme",
		BootstrapAdmin: "alice",
	})
	if err != nil {
		t.Fatalf("buildServeRuntime rt1: %v", err)
	}
	defer func() { _ = rt1.Close() }()
	srv1 := httptest.NewServer(rt1.HTTPHandler)
	defer srv1.Close()

	roRT, err := buildServeRuntime(context.Background(), serveOptions{
		DBURL:       dbFile,
		ObjectStore: objDir,
		TenantID:    "acme",
		KBID:        "eng",
		OrgID:       "acme",
		ReadOnly:    true,
	})
	if err != nil {
		t.Fatalf("buildServeRuntime roRT: %v", err)
	}
	defer func() { _ = roRT.Close() }()
	srvRO := httptest.NewServer(roRT.HTTPHandler)
	defer srvRO.Close()

	aliceTok, err := gateway.SignHS256Token([]byte(secret), gateway.JWTClaims{
		Subject: "alice", IdentityWatermark: "wm_alice_mkb", SessionID: "s_alice", ExpiresAt: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	bobTok, err := gateway.SignHS256Token([]byte(secret), gateway.JWTClaims{
		Subject: "bob", IdentityWatermark: "wm_bob_mkb", SessionID: "s_bob", ExpiresAt: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Grant bob org member + viewer ONLY on eng (not hr).
	var stdout, stderr bytes.Buffer
	if code := runCLI([]string{"perm", "grant", "--endpoint", srv1.URL, "--token", aliceTok, "--kb", "eng", "--type", "organization", "--relation", "member", "--subject", "user:bob"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("grant bob org member failed: %d %s", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"perm", "grant", "--endpoint", srv1.URL, "--token", aliceTok, "--kb", "eng", "--type", "knowledge_base", "--relation", "viewer", "--subject", "user:bob"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("grant bob eng viewer failed: %d %s", code, stderr.String())
	}

	// 1. Alice sees eng & hr; Bob sees ONLY eng.
	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"kb", "list", "--endpoint", srv1.URL, "--token", aliceTok, "--json"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("alice kb list failed: %d %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"eng"`) || !strings.Contains(stdout.String(), `"hr"`) {
		t.Fatalf("expected alice to see eng and hr, got:\n%s", stdout.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"kb", "list", "--endpoint", srv1.URL, "--token", bobTok, "--json"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("bob kb list failed: %d %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"eng"`) || strings.Contains(stdout.String(), `"hr"`) {
		t.Fatalf("expected bob to see ONLY eng, got:\n%s", stdout.String())
	}

	// 2. Same path notes/plan.md in eng vs hr stays completely isolated across CLI and MCP.
	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"doc", "put", "notes/plan.md", "--endpoint", srv1.URL, "--token", aliceTok, "--content", "# Eng Plan\n\nENG_CANARY_TOKEN_99.\n"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("put eng doc failed: %d %s", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"doc", "put", "notes/plan.md", "--endpoint", srv1.URL, "--token", aliceTok, "--kb", "hr", "--content", "# HR Plan\n\nHR_SECRET_CANARY_77.\n"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("put hr doc failed: %d %s", code, stderr.String())
	}

	// Bob reads eng ok, gets 404 on hr and unknown KB.
	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"doc", "get", "notes/plan.md", "--endpoint", srv1.URL, "--token", bobTok}, nil, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "ENG_CANARY_TOKEN_99") {
		t.Fatalf("bob read eng failed: code=%d out=%q err=%s", code, stdout.String(), stderr.String())
	}
	for _, targetKB := range []string{"hr", "nonexistent"} {
		req, _ := http.NewRequest(http.MethodGet, srv1.URL+"/v1/documents/notes/plan.md?kb="+targetKB, nil)
		req.Header.Set("Authorization", "Bearer "+bobTok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 for bob on kb=%s, got %d", targetKB, resp.StatusCode)
		}
	}

	// MCP knote_list_kbs & kb-scoped knote_retrieve_evidence.
	mcpReq := func(tok, body string) string {
		req, _ := http.NewRequest(http.MethodPost, srv1.URL+"/mcp", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("MCP HTTP=%d body=%s", resp.StatusCode, string(raw))
		}
		return string(raw)
	}
	if got := mcpReq(aliceTok, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"knote_list_kbs","arguments":{}}}`); !strings.Contains(got, `"eng"`) || !strings.Contains(got, `"hr"`) {
		t.Fatalf("knote_list_kbs missing expected KBs: %s", got)
	}
	if got := mcpReq(aliceTok, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"knote_retrieve_evidence","arguments":{"kb":"hr","query":"HR_SECRET_CANARY_77"}}}`); !strings.Contains(got, "HR_SECRET_CANARY_77") || strings.Contains(got, "ENG_CANARY_TOKEN_99") {
		t.Fatalf("kb=hr retrieve leaked or missed: %s", got)
	}

	// 3. Dynamically create sales KB on rt1; verify --read-only rejects creation.
	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"kb", "create", "sales", "--endpoint", srv1.URL, "--json"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("knote kb create sales failed: %d %s", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"doc", "put", "notes/plan.md", "--endpoint", srv1.URL, "--token", aliceTok, "--kb", "sales", "--content", "# Sales Plan\n\nSALES_CANARY_55.\n"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("put sales doc failed: %d %s", code, stderr.String())
	}
	if got := mcpReq(aliceTok, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"knote_retrieve_evidence","arguments":{"kb":"sales","query":"SALES_CANARY_55"}}}`); !strings.Contains(got, "SALES_CANARY_55") {
		t.Fatalf("kb=sales retrieve missed: %s", got)
	}
	roReq, _ := http.NewRequest(http.MethodPost, srvRO.URL+"/v1/admin/kbs", strings.NewReader(`{"kb_id":"blocked"}`))
	roReq.Header.Set("Authorization", "Bearer "+admin)
	roReq.Header.Set("Content-Type", "application/json")
	roResp, err := http.DefaultClient.Do(roReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = roResp.Body.Close()
	if roResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 read_only on POST /v1/admin/kbs, got %d", roResp.StatusCode)
	}
}

func TestServeReadOnlyStartupPerformsZeroMutations(t *testing.T) {
	clearKnoteEnv(t)

	const (
		storeID = "01J00000000000000000000R01"
		modelID = "01J00000000000000000000R02"
		secret  = "test-read-only-zero-mutations-jwt-secret-32-bytes"
		admin   = "test-read-only-admin-token"
	)
	localFGA, err := authz.NewLocalAuthorizer(modelID, nil)
	if err != nil {
		t.Fatal(err)
	}
	baseFGA := newInMemoryOpenFGAHTTPServer(t, storeID, modelID, localFGA)
	defer baseFGA.Close()

	var fgaWriteCalls atomic.Int64
	var fgaTracking atomic.Bool
	spyFGA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fgaTracking.Load() && r.Method == http.MethodPost &&
			(strings.HasSuffix(r.URL.Path, "/write") ||
				r.URL.Path == "/stores" ||
				strings.HasSuffix(r.URL.Path, "/authorization-models")) {
			fgaWriteCalls.Add(1)
		}
		baseFGA.Config.Handler.ServeHTTP(w, r)
	}))
	defer spyFGA.Close()

	t.Setenv(openFGAEndpointEnv, spyFGA.URL)
	t.Setenv(authz.APITokenEnv, "test-fga-token")
	t.Setenv(openFGAStoreIDEnv, storeID)
	t.Setenv(openFGAModelIDEnv, modelID)
	t.Setenv(mcpJWTSecretEnv, secret)
	t.Setenv(adminTokenEnv, admin)

	dataDir := t.TempDir()
	ctx := context.Background()
	seedRT, err := buildServeRuntime(ctx, serveOptions{
		DataDir:        dataDir,
		TenantID:       "acme",
		KBID:           "eng",
		OrgID:          "acme",
		BootstrapAdmin: "alice",
	})
	if err != nil {
		t.Fatalf("seed buildServeRuntime: %v", err)
	}
	seedSrv := httptest.NewServer(seedRT.HTTPHandler)
	aliceTok, err := gateway.SignHS256Token([]byte(secret), gateway.JWTClaims{
		Subject: "alice", IdentityWatermark: "wm_alice_ro", SessionID: "s_alice_ro", ExpiresAt: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	putReq, _ := http.NewRequest(http.MethodPut, seedSrv.URL+"/v1/documents/eng/doc.md", strings.NewReader("# RO Doc\n\nREAD_ONLY_CANARY_ZERO_WRITES.\n"))
	putReq.Header.Set("Authorization", "Bearer "+aliceTok)
	putReq.Header.Set("Content-Type", "text/markdown")
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil || putResp.StatusCode != http.StatusCreated {
		t.Fatalf("seed PUT failed: resp=%v err=%v", putResp, err)
	}
	_ = putResp.Body.Close()
	seedSrv.Close()
	if err := seedRT.Close(); err != nil {
		t.Fatalf("seedRT.Close: %v", err)
	}

	controlFile := filepath.Join(dataDir, "control.json")
	beforeBytes, err := os.ReadFile(controlFile)
	if err != nil {
		t.Fatalf("read control.json: %v", err)
	}
	if err := os.Chmod(controlFile, 0o444); err != nil {
		t.Fatalf("chmod control.json read-only: %v", err)
	}
	defer func() { _ = os.Chmod(controlFile, 0o644) }()

	// Enable OpenFGA write tracking and boot --read-only (even with --bootstrap-admin set!).
	fgaTracking.Store(true)
	roRT, err := buildServeRuntime(ctx, serveOptions{
		DataDir:        dataDir,
		TenantID:       "acme",
		KBID:           "eng",
		OrgID:          "acme",
		BootstrapAdmin: "bob", // must NOT write bootstrap grant on read-only replica
		ReadOnly:       true,
	})
	if err != nil {
		t.Fatalf("read-only buildServeRuntime failed: %v", err)
	}
	defer func() { _ = roRT.Close() }()
	roSrv := httptest.NewServer(roRT.HTTPHandler)
	defer roSrv.Close()

	// Verify reads and MCP retrieval work without writing to OpenFGA or control.json.
	getReq, _ := http.NewRequest(http.MethodGet, roSrv.URL+"/v1/documents/eng/doc.md", nil)
	getReq.Header.Set("Authorization", "Bearer "+aliceTok)
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil || getResp.StatusCode != http.StatusOK {
		t.Fatalf("read-only GET failed: resp=%v err=%v", getResp, err)
	}
	_ = getResp.Body.Close()

	mcpReq, _ := http.NewRequest(http.MethodPost, roSrv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"knote_retrieve_evidence","arguments":{"query":"READ_ONLY_CANARY_ZERO_WRITES"}}}`))
	mcpReq.Header.Set("Authorization", "Bearer "+aliceTok)
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpResp, err := http.DefaultClient.Do(mcpReq)
	if err != nil {
		t.Fatalf("read-only MCP retrieve: %v", err)
	}
	mcpBody, _ := io.ReadAll(mcpResp.Body)
	_ = mcpResp.Body.Close()
	if mcpResp.StatusCode != http.StatusOK || !strings.Contains(string(mcpBody), "READ_ONLY_CANARY_ZERO_WRITES") {
		t.Fatalf("read-only MCP retrieve unexpected status=%d body=%s", mcpResp.StatusCode, mcpBody)
	}

	// Admin reconcile must be rejected on read-only instance.
	recReq, _ := http.NewRequest(http.MethodPost, roSrv.URL+"/v1/admin/reconcile", strings.NewReader(`{"prune":false}`))
	recReq.Header.Set("Authorization", "Bearer "+admin)
	recReq.Header.Set("Content-Type", "application/json")
	recResp, err := http.DefaultClient.Do(recReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = recResp.Body.Close()
	if recResp.StatusCode != http.StatusForbidden {
		t.Fatalf("read-only reconcile status=%d, want 403", recResp.StatusCode)
	}

	if got := fgaWriteCalls.Load(); got != 0 {
		t.Fatalf("read-only startup/serving issued %d OpenFGA write calls, want 0", got)
	}
	afterBytes, err := os.ReadFile(controlFile)
	if err != nil {
		t.Fatalf("re-read control.json: %v", err)
	}
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatalf("control.json was mutated during read-only startup/serving")
	}
}
