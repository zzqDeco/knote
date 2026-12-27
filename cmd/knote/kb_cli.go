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
)

type kbSummaryCLI struct {
	KBID      string `json:"kb_id"`
	TenantID  string `json:"tenant_id"`
	OrgID     string `json:"organization_id"`
	IsDefault bool   `json:"is_default"`
}

type listKBsResultCLI struct {
	DefaultKB      string         `json:"default_kb"`
	KnowledgeBases []kbSummaryCLI `json:"knowledge_bases"`
}

const remoteKBEnv = "KNOTE_KB"

func resolveKBFlag(flagVal string) string {
	if trimmed := strings.TrimSpace(flagVal); trimmed != "" {
		return trimmed
	}
	return strings.TrimSpace(os.Getenv(remoteKBEnv))
}

func runKBCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printKBUsage(stdout)
		return 0
	}
	switch args[0] {
	case "list", "ls":
		return runKBList(args[1:], stdout, stderr)
	case "create":
		return runKBCreate(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown kb subcommand %q\n\n", args[0])
		printKBUsage(stderr)
		return 2
	}
}

func printKBUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  knote kb list [--endpoint URL] [--token TOK] [--json]
  knote kb create <kb-id> [--org ORG] [--endpoint URL] [--json]   (uses KNOTE_ADMIN_TOKEN)
`)
}

func runKBList(args []string, stdout, stderr io.Writer) int {
	args = reorderFlagsBeforePositional(args, map[string]bool{"json": true})
	fs := flag.NewFlagSet("kb list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", "", "knote server base URL (default KNOTE_ENDPOINT)")
	token := fs.String("token", "", "bearer JWT token (default KNOTE_TOKEN)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	client, err := newRemoteClient(*endpoint, *token, defaultRemoteTimeout, true)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultRemoteTimeout)
	defer cancel()
	_, raw, err := client.do(ctx, http.MethodGet, "/v1/kbs", nil, "", nil, nil)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var res listKBsResultCLI
	if err := json.Unmarshal(raw, &res); err != nil {
		fmt.Fprintf(stderr, "decode response: %v\n", err)
		return 1
	}
	if *jsonOut {
		return writeCLIJSON(stdout, stderr, res)
	}
	for _, kb := range res.KnowledgeBases {
		mark := ""
		if kb.IsDefault {
			mark = " (default)"
		}
		fmt.Fprintf(stdout, "%s  tenant=%s  org=%s%s\n", kb.KBID, kb.TenantID, kb.OrgID, mark)
	}
	return 0
}

func runKBCreate(args []string, stdout, stderr io.Writer) int {
	args = reorderFlagsBeforePositional(args, map[string]bool{"json": true})
	fs := flag.NewFlagSet("kb create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", strings.TrimSpace(os.Getenv(remoteEndpointEnv)), "knote serve base URL (default KNOTE_ENDPOINT or http://127.0.0.1:8090)")
	orgID := fs.String("org", "", "optional organization ID (defaults to server --org)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 || strings.TrimSpace(fs.Arg(0)) == "" {
		fmt.Fprintln(stderr, "usage: knote kb create <kb-id> [--org ORG] [--endpoint URL] [--json]")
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
	bodyBytes, err := json.Marshal(struct {
		KBID  string `json:"kb_id"`
		OrgID string `json:"organization_id,omitempty"`
	}{
		KBID:  strings.TrimSpace(fs.Arg(0)),
		OrgID: strings.TrimSpace(*orgID),
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/admin/kbs", bytes.NewReader(bodyBytes))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	req.Header.Set("Authorization", "Bearer "+adminToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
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
