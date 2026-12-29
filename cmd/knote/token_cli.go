package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

type cliAccessTokenMetadata struct {
	TokenID     string     `json:"token_id"`
	Name        string     `json:"name"`
	PrincipalID string     `json:"principal_id"`
	ReadOnly    bool       `json:"read_only"`
	AllowedKBs  []string   `json:"allowed_kbs,omitempty"`
	AgentID     string     `json:"agent_id,omitempty"`
	Status      string     `json:"status"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	RevokedBy   string     `json:"revoked_by,omitempty"`
}

type cliCreateAccessTokenResult struct {
	Token       string                 `json:"token"`
	AccessToken cliAccessTokenMetadata `json:"access_token"`
}

type cliListAccessTokensResult struct {
	Tokens []cliAccessTokenMetadata `json:"tokens"`
}

func runTokenCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printTokenUsage(stdout)
		return 0
	}
	switch args[0] {
	case "create", "new":
		return runTokenCreate(args[1:], stdout, stderr)
	case "list", "ls":
		return runTokenList(args[1:], stdout, stderr)
	case "revoke", "rm", "delete":
		return runTokenRevoke(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown token subcommand %q\n\n", args[0])
		printTokenUsage(stderr)
		return 2
	}
}

func printTokenUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  knote token create --name NAME [--principal USER] [--read-only] [--kb KB1,KB2] [--agent AGENT] [--ttl 0|720h|30d] [--endpoint URL] [--token TOK] [--admin-token ADMIN_TOK] [--json]
  knote token list [--principal USER] [--endpoint URL] [--token TOK] [--admin-token ADMIN_TOK] [--json]
  knote token revoke <token-id> [--endpoint URL] [--token TOK] [--admin-token ADMIN_TOK] [--json]
`)
}

func resolveTokenBearer(tokenFlag, adminTokenFlag string, preferAdmin bool) (string, error) {
	if v := strings.TrimSpace(adminTokenFlag); v != "" {
		return v, nil
	}
	if v := strings.TrimSpace(tokenFlag); v != "" {
		return v, nil
	}
	envAdmin := strings.TrimSpace(os.Getenv(adminTokenEnv))
	envTok := strings.TrimSpace(os.Getenv(remoteTokenEnv))
	if envAdmin != "" && (envTok == "" || preferAdmin) {
		return envAdmin, nil
	}
	if envTok != "" {
		return envTok, nil
	}
	return "", fmt.Errorf("--token / %s or --admin-token / %s is required", remoteTokenEnv, adminTokenEnv)
}

func parseTokenTTLSeconds(raw string) (*int64, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "0" || strings.EqualFold(trimmed, "never") || strings.EqualFold(trimmed, "none") {
		zero := int64(0)
		return &zero, nil
	}
	if strings.HasSuffix(strings.ToLower(trimmed), "d") {
		daysRaw := strings.TrimSpace(trimmed[:len(trimmed)-1])
		days, err := strconv.ParseInt(daysRaw, 10, 64)
		if err != nil || days <= 0 || days > 3650 {
			return nil, fmt.Errorf("invalid --ttl %q: day count must be between 1 and 3650", raw)
		}
		secs := days * 86400
		return &secs, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil || d < time.Second {
		return nil, fmt.Errorf("invalid --ttl %q: use 0/never, a Go duration >= 1s (e.g. 24h), or days (e.g. 30d)", raw)
	}
	secs := int64(d / time.Second)
	if secs > 10*365*86400 {
		return nil, fmt.Errorf("invalid --ttl %q: exceeds 10-year maximum", raw)
	}
	return &secs, nil
}

func parseCommaList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	sort.Strings(out)
	return out
}

func runTokenCreate(args []string, stdout, stderr io.Writer) int {
	args = reorderFlagsBeforePositional(args, map[string]bool{
		"read-only": true,
		"json":      true,
	})
	fs := flag.NewFlagSet("token create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", "", "knote server base URL (default KNOTE_ENDPOINT)")
	tokenFlag := fs.String("token", "", "bearer token for self-service creation (default KNOTE_TOKEN)")
	adminTokenFlag := fs.String("admin-token", "", "admin bearer token for cross-principal creation (default KNOTE_ADMIN_TOKEN)")
	name := fs.String("name", "", "human-readable token name (e.g. fx-macbook)")
	principal := fs.String("principal", "", "target principal ID (required with admin token; optional for self-service)")
	readOnly := fs.Bool("read-only", false, "restrict token to read-only operations")
	kbsRaw := fs.String("kb", "", "optional comma-separated allowed knowledge base IDs")
	agentID := fs.String("agent", "", "optional agent_id metadata bound to this token")
	ttlRaw := fs.String("ttl", "0", "optional token lifetime (e.g. 0/never, 24h, 30d)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if strings.TrimSpace(*name) == "" {
		fmt.Fprintln(stderr, "--name is required")
		return 2
	}
	ttlSecs, err := parseTokenTTLSeconds(*ttlRaw)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	bearer, err := resolveTokenBearer(*tokenFlag, *adminTokenFlag, strings.TrimSpace(*principal) != "")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	client, err := newRemoteClient(*endpoint, bearer, defaultRemoteTimeout, true)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	client.kb = ""

	payload, err := json.Marshal(struct {
		Name        string   `json:"name"`
		PrincipalID string   `json:"principal_id,omitempty"`
		ReadOnly    bool     `json:"read_only,omitempty"`
		AllowedKBs  []string `json:"allowed_kbs,omitempty"`
		AgentID     string   `json:"agent_id,omitempty"`
		TTLSeconds  *int64   `json:"ttl_seconds,omitempty"`
	}{
		Name:        strings.TrimSpace(*name),
		PrincipalID: strings.TrimSpace(*principal),
		ReadOnly:    *readOnly,
		AllowedKBs:  parseCommaList(*kbsRaw),
		AgentID:     strings.TrimSpace(*agentID),
		TTLSeconds:  ttlSecs,
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), defaultRemoteTimeout)
	defer cancel()
	_, raw, err := client.do(ctx, http.MethodPost, "/v1/tokens", nil, "application/json", payload, nil)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var res cliCreateAccessTokenResult
	if err := json.Unmarshal(raw, &res); err != nil {
		fmt.Fprintf(stderr, "decode response: %v\n", err)
		return 1
	}
	if *jsonOut {
		return writeCLIJSON(stdout, stderr, res)
	}
	kbs := "all"
	if len(res.AccessToken.AllowedKBs) > 0 {
		kbs = strings.Join(res.AccessToken.AllowedKBs, ",")
	}
	exp := "never"
	if res.AccessToken.ExpiresAt != nil {
		exp = res.AccessToken.ExpiresAt.UTC().Format(time.RFC3339)
	}
	fmt.Fprintf(stdout, "token=%s\ntoken_id=%s principal=%s name=%s read_only=%t kbs=%s expires=%s\n",
		res.Token, res.AccessToken.TokenID, res.AccessToken.PrincipalID, res.AccessToken.Name,
		res.AccessToken.ReadOnly, kbs, exp)
	fmt.Fprintln(stderr, "note: save this token now; it will not be shown again.")
	return 0
}

func runTokenList(args []string, stdout, stderr io.Writer) int {
	args = reorderFlagsBeforePositional(args, map[string]bool{"json": true})
	fs := flag.NewFlagSet("token list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", "", "knote server base URL (default KNOTE_ENDPOINT)")
	tokenFlag := fs.String("token", "", "bearer token (default KNOTE_TOKEN)")
	adminTokenFlag := fs.String("admin-token", "", "admin bearer token (default KNOTE_ADMIN_TOKEN)")
	principal := fs.String("principal", "", "optional principal ID filter")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	bearer, err := resolveTokenBearer(*tokenFlag, *adminTokenFlag, strings.TrimSpace(*principal) != "")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	client, err := newRemoteClient(*endpoint, bearer, defaultRemoteTimeout, true)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	client.kb = ""

	q := url.Values{}
	if p := strings.TrimSpace(*principal); p != "" {
		q.Set("principal_id", p)
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultRemoteTimeout)
	defer cancel()
	_, raw, err := client.do(ctx, http.MethodGet, "/v1/tokens", q, "", nil, nil)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var res cliListAccessTokensResult
	if err := json.Unmarshal(raw, &res); err != nil {
		fmt.Fprintf(stderr, "decode response: %v\n", err)
		return 1
	}
	if *jsonOut {
		return writeCLIJSON(stdout, stderr, res)
	}
	if len(res.Tokens) == 0 {
		fmt.Fprintln(stdout, "(no tokens)")
		return 0
	}
	for _, tok := range res.Tokens {
		kbs := "all"
		if len(tok.AllowedKBs) > 0 {
			kbs = strings.Join(tok.AllowedKBs, ",")
		}
		exp := "never"
		if tok.ExpiresAt != nil {
			exp = tok.ExpiresAt.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(stdout, "%s  status=%s  principal=%s  name=%s  read_only=%t  kbs=%s  expires=%s\n",
			tok.TokenID, tok.Status, tok.PrincipalID, tok.Name, tok.ReadOnly, kbs, exp)
	}
	return 0
}

func runTokenRevoke(args []string, stdout, stderr io.Writer) int {
	args = reorderFlagsBeforePositional(args, map[string]bool{"json": true})
	fs := flag.NewFlagSet("token revoke", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", "", "knote server base URL (default KNOTE_ENDPOINT)")
	tokenFlag := fs.String("token", "", "bearer token (default KNOTE_TOKEN)")
	adminTokenFlag := fs.String("admin-token", "", "admin bearer token (default KNOTE_ADMIN_TOKEN)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 || strings.TrimSpace(fs.Arg(0)) == "" {
		fmt.Fprintln(stderr, "usage: knote token revoke <token-id> [--endpoint URL] [--token TOK] [--admin-token ADMIN_TOK] [--json]")
		return 2
	}
	tokenID := strings.TrimSpace(fs.Arg(0))
	bearer, err := resolveTokenBearer(*tokenFlag, *adminTokenFlag, false)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	client, err := newRemoteClient(*endpoint, bearer, defaultRemoteTimeout, true)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	client.kb = ""

	ctx, cancel := context.WithTimeout(context.Background(), defaultRemoteTimeout)
	defer cancel()
	_, raw, err := client.do(ctx, http.MethodDelete, "/v1/tokens/"+url.PathEscape(tokenID), nil, "", nil, nil)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var res cliAccessTokenMetadata
	if err := json.Unmarshal(raw, &res); err != nil {
		fmt.Fprintf(stderr, "decode response: %v\n", err)
		return 1
	}
	if *jsonOut {
		return writeCLIJSON(stdout, stderr, res)
	}
	fmt.Fprintf(stdout, "revoked token_id=%s status=%s principal=%s\n", res.TokenID, res.Status, res.PrincipalID)
	return 0
}

func runMCPConfigCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp-config", flag.ContinueOnError)
	fs.SetOutput(stderr)
	clientKind := fs.String("client", "generic", "target MCP client format: generic, claude, cursor, fx, codex")
	serverName := fs.String("name", "knote", "MCP server entry name")
	endpoint := fs.String("endpoint", "", "knote server base URL (default KNOTE_ENDPOINT or http://127.0.0.1:8090)")
	tokenFlag := fs.String("token", "", "bearer PAT or JWT token (default KNOTE_TOKEN)")
	kbFlag := fs.String("kb", "", "optional target knowledge base ID (default KNOTE_KB)")
	transport := fs.String("transport", "http", "MCP transport: http or stdio")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	kind := strings.ToLower(strings.TrimSpace(*clientKind))
	switch kind {
	case "generic", "claude", "cursor", "fx", "codex":
	default:
		fmt.Fprintf(stderr, "unsupported --client %q: must be generic, claude, cursor, fx, or codex\n", *clientKind)
		return 2
	}
	mode := strings.ToLower(strings.TrimSpace(*transport))
	if mode != "http" && mode != "stdio" {
		fmt.Fprintf(stderr, "unsupported --transport %q: must be http or stdio\n", *transport)
		return 2
	}
	name := strings.TrimSpace(*serverName)
	if name == "" || strings.ContainsAny(name, " \t\r\n.\"[]") {
		fmt.Fprintf(stderr, "invalid --name %q\n", *serverName)
		return 2
	}
	kb := resolveKBFlag(*kbFlag)

	if mode == "stdio" {
		cmdArgs := []string{"serve", "--mcp-stdio", "--data-dir", "./knote-data"}
		if kb != "" {
			cmdArgs = append(cmdArgs, "--kb", kb)
		}
		envMap := map[string]string{
			"KNOTE_OPENFGA_ENDPOINT":                "http://127.0.0.1:8080",
			"KNOTE_OPENFGA_API_TOKEN":               "<OPENFGA_TOKEN>",
			"KNOTE_PERMISSIONED_PRINCIPAL":          "<USER_ID>",
			"KNOTE_PERMISSIONED_IDENTITY_WATERMARK": "local-stdio-v1",
		}
		if kind == "codex" {
			fmt.Fprintf(stdout, "[mcp_servers.%s]\ncommand = \"knote\"\nargs = [", name)
			for i, a := range cmdArgs {
				if i > 0 {
					fmt.Fprint(stdout, ", ")
				}
				fmt.Fprint(stdout, strconv.Quote(a))
			}
			fmt.Fprintln(stdout, "]")
			fmt.Fprintf(stdout, "\n[mcp_servers.%s.env]\n", name)
			envKeys := make([]string, 0, len(envMap))
			for k := range envMap {
				envKeys = append(envKeys, k)
			}
			sort.Strings(envKeys)
			for _, k := range envKeys {
				fmt.Fprintf(stdout, "%s = %s\n", k, strconv.Quote(envMap[k]))
			}
			return 0
		}
		cfg := map[string]any{
			"mcpServers": map[string]any{
				name: map[string]any{
					"command": "knote",
					"args":    cmdArgs,
					"env":     envMap,
				},
			},
		}
		return writeCLIJSON(stdout, stderr, cfg)
	}

	baseURL := strings.TrimRight(strings.TrimSpace(*endpoint), "/")
	if baseURL == "" {
		baseURL = strings.TrimRight(strings.TrimSpace(os.Getenv(remoteEndpointEnv)), "/")
	}
	if baseURL == "" {
		baseURL = defaultRemoteEndpoint
	}
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		fmt.Fprintf(stderr, "invalid --endpoint %q: must be an http(s) URL\n", baseURL)
		return 2
	}
	mcpURL := baseURL
	if !strings.HasSuffix(u.Path, "/mcp") {
		mcpURL = baseURL + "/mcp"
	}

	tok := strings.TrimSpace(*tokenFlag)
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv(remoteTokenEnv))
	}
	if tok == "" {
		tok = "<YOUR_KNOTE_TOKEN>"
	}

	headers := map[string]string{
		"Authorization": "Bearer " + tok,
	}
	if kb != "" {
		headers["X-Knote-KB"] = kb
	}

	if kind == "codex" {
		fmt.Fprintf(stdout, "[mcp_servers.%s]\nurl = %s\n", name, strconv.Quote(mcpURL))
		fmt.Fprintf(stdout, "\n[mcp_servers.%s.http_headers]\n", name)
		headerKeys := make([]string, 0, len(headers))
		for k := range headers {
			headerKeys = append(headerKeys, k)
		}
		sort.Strings(headerKeys)
		for _, k := range headerKeys {
			fmt.Fprintf(stdout, "%s = %s\n", strconv.Quote(k), strconv.Quote(headers[k]))
		}
		return 0
	}

	if kind == "fx" && strings.TrimSpace(*tokenFlag) == "" {
		entry := map[string]any{
			"type":             "http",
			"url":              mcpURL,
			"bearer_token_env": remoteTokenEnv,
		}
		if kb != "" {
			entry["headers"] = map[string]string{
				"X-Knote-KB": kb,
			}
		}
		cfg := map[string]any{
			"mcpServers": map[string]any{
				name: entry,
			},
		}
		return writeCLIJSON(stdout, stderr, cfg)
	}

	entry := map[string]any{
		"url":     mcpURL,
		"headers": headers,
	}
	if kind != "cursor" {
		entry["type"] = "http"
	}
	cfg := map[string]any{
		"mcpServers": map[string]any{
			name: entry,
		},
	}
	return writeCLIJSON(stdout, stderr, cfg)
}
