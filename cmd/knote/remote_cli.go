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
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/controlstore"
	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/protocol"
)

const (
	defaultRemoteEndpoint          = "http://127.0.0.1:8090"
	defaultRemoteTimeout           = 30 * time.Second
	defaultSyncTimeout             = 15 * time.Minute
	defaultSyncRateLimitRetries    = 5
	defaultRateLimitInitialBackoff = 1 * time.Second
	defaultRateLimitMinRetryWait   = 100 * time.Millisecond
	defaultRateLimitMaxRetryWait   = 65 * time.Second
	maxRemoteResponseSize          = 16 << 20 // 16 MiB
)

var (
	remoteSleep = sleepWithContext
	remoteNow   = time.Now
)

type remoteClient struct {
	baseURL             string
	token               string
	kb                  string
	client              *http.Client
	maxRateLimitRetries int
	maxRetryWait        time.Duration
	rateLimitRetries    int
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func parseRetryAfter(header string, now time.Time) (time.Duration, bool) {
	raw := strings.TrimSpace(header)
	if raw == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs >= 0 {
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(raw); err == nil {
		return t.Sub(now), true
	}
	return 0, false
}

func rateLimitRetryDelay(retryAfterHeader string, attempt int, now time.Time, maxWait time.Duration) time.Duration {
	if maxWait <= 0 {
		maxWait = defaultRateLimitMaxRetryWait
	}
	var wait time.Duration
	if d, ok := parseRetryAfter(retryAfterHeader, now); ok {
		wait = d
	} else {
		shift := attempt
		if shift < 0 {
			shift = 0
		}
		if shift > 6 {
			shift = 6
		}
		wait = defaultRateLimitInitialBackoff << shift
	}
	if wait < defaultRateLimitMinRetryWait {
		wait = defaultRateLimitMinRetryWait
	}
	if wait > maxWait {
		wait = maxWait
	}
	return wait
}

func newRemoteClient(endpoint, token string, timeout time.Duration, requireToken bool) (*remoteClient, error) {
	base := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if base == "" {
		base = strings.TrimRight(strings.TrimSpace(os.Getenv(remoteEndpointEnv)), "/")
	}
	if base == "" {
		base = defaultRemoteEndpoint
	}
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid --endpoint %q: must be an http(s) URL", base)
	}
	tok := strings.TrimSpace(token)
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv(remoteTokenEnv))
	}
	if requireToken && tok == "" {
		return nil, fmt.Errorf("--token or %s is required", remoteTokenEnv)
	}
	if timeout <= 0 {
		timeout = defaultRemoteTimeout
	}
	return &remoteClient{
		baseURL: base,
		token:   tok,
		kb:      resolveKBFlag(""),
		client:  &http.Client{Timeout: timeout},
	}, nil
}

func (c *remoteClient) do(
	ctx context.Context,
	method string,
	reqPath string,
	query url.Values,
	contentType string,
	body []byte,
	headers map[string]string,
) (int, []byte, error) {
	fullURL := c.baseURL + reqPath
	if len(query) > 0 {
		fullURL += "?" + query.Encode()
	}
	for attempt := 0; ; attempt++ {
		var rdr io.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, fullURL, rdr)
		if err != nil {
			return 0, nil, err
		}
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		if c.kb != "" {
			req.Header.Set("X-Knote-KB", c.kb)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		for k, v := range headers {
			if strings.TrimSpace(v) != "" {
				req.Header.Set(k, v)
			}
		}
		resp, err := c.client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxRemoteResponseSize))
		_ = resp.Body.Close()
		if readErr != nil {
			return resp.StatusCode, nil, readErr
		}
		if resp.StatusCode == http.StatusTooManyRequests && attempt < c.maxRateLimitRetries {
			wait := rateLimitRetryDelay(resp.Header.Get("Retry-After"), attempt, remoteNow(), c.maxRetryWait)
			c.rateLimitRetries++
			if err := remoteSleep(ctx, wait); err != nil {
				return resp.StatusCode, data, fmt.Errorf("rate limited (HTTP 429) while waiting to retry: %w", err)
			}
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return resp.StatusCode, data, fmt.Errorf("server returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
		}
		return resp.StatusCode, data, nil
	}
}

func (c *remoteClient) callMCPTool(ctx context.Context, toolName string, arguments any, out any) error {
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      toolName,
			"arguments": arguments,
		},
	})
	if err != nil {
		return err
	}
	_, raw, err := c.do(ctx, http.MethodPost, "/mcp", nil, "application/json", payload, nil)
	if err != nil {
		return err
	}
	var rpcResp struct {
		Result *struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			StructuredContent json.RawMessage `json:"structuredContent"`
			IsError           bool            `json:"isError"`
		} `json:"result"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &rpcResp); err != nil {
		return fmt.Errorf("decode MCP response: %w", err)
	}
	if rpcResp.Error != nil {
		return fmt.Errorf("MCP error (%d): %s", rpcResp.Error.Code, rpcResp.Error.Message)
	}
	if rpcResp.Result == nil {
		return fmt.Errorf("empty MCP result")
	}
	if rpcResp.Result.IsError {
		msg := "tool error"
		if len(rpcResp.Result.Content) > 0 && rpcResp.Result.Content[0].Text != "" {
			msg = rpcResp.Result.Content[0].Text
		}
		return errors.New(msg)
	}
	if out == nil {
		return nil
	}
	if len(rpcResp.Result.StructuredContent) > 0 {
		return json.Unmarshal(rpcResp.Result.StructuredContent, out)
	}
	if len(rpcResp.Result.Content) > 0 {
		return json.Unmarshal([]byte(rpcResp.Result.Content[0].Text), out)
	}
	return fmt.Errorf("MCP tool %s returned no structured content", toolName)
}

func escapeDocURLPath(docPath string) string {
	cleaned := strings.TrimPrefix(strings.TrimSpace(docPath), "/")
	parts := strings.Split(cleaned, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return "/v1/documents/" + strings.Join(parts, "/")
}

// reorderFlagsBeforePositional moves flag tokens ahead of positional arguments
// so stdlib flag.FlagSet parses forms like `knote doc get eng/a.md --json`.
func reorderFlagsBeforePositional(args []string, boolFlags map[string]bool) []string {
	var flags []string
	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			name := strings.TrimLeft(arg, "-")
			if strings.Contains(name, "=") {
				flags = append(flags, arg)
				continue
			}
			if name == "h" || name == "help" || boolFlags[name] {
				flags = append(flags, arg)
				continue
			}
			flags = append(flags, arg)
			if i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positional = append(positional, arg)
	}
	return append(flags, positional...)
}

func runDocCommand(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printDocUsage(stdout)
		return 0
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "list", "ls":
		return runDocList(rest, stdout, stderr)
	case "get", "read":
		return runDocGet(rest, stdout, stderr)
	case "history", "revisions":
		return runDocHistory(rest, stdout, stderr)
	case "restore":
		return runDocRestore(rest, stdout, stderr)
	case "put", "write":
		return runDocPut(rest, stdin, stdout, stderr)
	case "patch":
		return runDocPatch(rest, stdin, stdout, stderr)
	case "rm", "delete":
		return runDocDelete(rest, stdout, stderr)
	case "mv", "move":
		return runDocMove(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown doc subcommand %q\n\n", sub)
		printDocUsage(stderr)
		return 2
	}
}

func printDocUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  knote doc list [--prefix <path>] [--endpoint URL] [--token TOK] [--json]
  knote doc get <path> [--revision N] [--heading H] [--start-line N] [--end-line M] [--endpoint URL] [--token TOK] [--json]
  knote doc history <path> [--limit N] [--endpoint URL] [--token TOK] [--json]
  knote doc restore <path> --revision N [--if-match ETAG] [--endpoint URL] [--token TOK] [--json]
  knote doc put <path> (--file FILE | --content TEXT | --stdin) [--if-match ETAG] [--create-only] [--endpoint URL] [--token TOK] [--json]
  knote doc patch <path> (--heading H [--file FILE | --content TEXT | --stdin] | --old TEXT --new TEXT [--replace-all]) [--if-match ETAG] [--endpoint URL] [--token TOK] [--json]
  knote doc rm <path> [--if-match ETAG] [--endpoint URL] [--token TOK] [--json]
  knote doc mv <from-path> <to-path> [--if-match ETAG] [--endpoint URL] [--token TOK] [--json]
`)
}

func runDocList(args []string, stdout, stderr io.Writer) int {
	args = reorderFlagsBeforePositional(args, map[string]bool{"json": true})
	fs := flag.NewFlagSet("doc list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", "", "knote server base URL (default KNOTE_ENDPOINT)")
	token := fs.String("token", "", "bearer JWT token (default KNOTE_TOKEN)")
	kb := fs.String("kb", "", "optional target knowledge base ID (default KNOTE_KB)")
	prefix := fs.String("prefix", "", "optional folder/path prefix filter")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "doc list accepts at most one optional prefix argument")
		return 2
	}
	if *prefix == "" && fs.NArg() == 1 {
		*prefix = fs.Arg(0)
	}
	client, err := newRemoteClient(*endpoint, *token, defaultRemoteTimeout, true)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	client.kb = resolveKBFlag(*kb)
	q := url.Values{}
	if strings.TrimSpace(*prefix) != "" {
		q.Set("prefix", strings.TrimSpace(*prefix))
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultRemoteTimeout)
	defer cancel()
	_, raw, err := client.do(ctx, http.MethodGet, "/v1/documents", q, "", nil, nil)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var res authorized.ListDocumentsResult
	if err := json.Unmarshal(raw, &res); err != nil {
		fmt.Fprintf(stderr, "decode response: %v\n", err)
		return 1
	}
	if *jsonOut {
		return writeCLIJSON(stdout, stderr, res)
	}
	for _, f := range res.Folders {
		fmt.Fprintf(stdout, "dir  %s/\n", f.Path)
	}
	for _, d := range res.Documents {
		fmt.Fprintf(stdout, "doc  %s  etag=%s  title=%q\n", d.Path, d.ETag, d.Title)
	}
	return 0
}

func runDocGet(args []string, stdout, stderr io.Writer) int {
	args = reorderFlagsBeforePositional(args, map[string]bool{"json": true})
	fs := flag.NewFlagSet("doc get", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", "", "knote server base URL (default KNOTE_ENDPOINT)")
	token := fs.String("token", "", "bearer JWT token (default KNOTE_TOKEN)")
	kb := fs.String("kb", "", "optional target knowledge base ID (default KNOTE_KB)")
	heading := fs.String("heading", "", "optional heading section slice")
	revision := fs.Int64("revision", 0, "optional historical revision number")
	startLine := fs.Int("start-line", 0, "optional 1-indexed start line")
	endLine := fs.Int("end-line", 0, "optional 1-indexed end line")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: knote doc get <path> [flags]")
		return 2
	}
	if *revision < 0 {
		fmt.Fprintln(stderr, "--revision must be >= 0")
		return 2
	}
	docPath := fs.Arg(0)
	client, err := newRemoteClient(*endpoint, *token, defaultRemoteTimeout, true)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	client.kb = resolveKBFlag(*kb)
	q := url.Values{}
	if *revision > 0 {
		q.Set("revision", strconv.FormatInt(*revision, 10))
	}
	if strings.TrimSpace(*heading) != "" {
		q.Set("heading", strings.TrimSpace(*heading))
	}
	if *startLine > 0 {
		q.Set("start_line", strconv.Itoa(*startLine))
	}
	if *endLine > 0 {
		q.Set("end_line", strconv.Itoa(*endLine))
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultRemoteTimeout)
	defer cancel()
	_, raw, err := client.do(ctx, http.MethodGet, escapeDocURLPath(docPath), q, "", nil, nil)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var res authorized.ReadDocumentResult
	if err := json.Unmarshal(raw, &res); err != nil {
		fmt.Fprintf(stderr, "decode response: %v\n", err)
		return 1
	}
	if *jsonOut {
		return writeCLIJSON(stdout, stderr, res)
	}
	_, _ = io.WriteString(stdout, res.Content)
	if len(res.Content) > 0 && !strings.HasSuffix(res.Content, "\n") {
		_, _ = io.WriteString(stdout, "\n")
	}
	return 0
}

func runDocHistory(args []string, stdout, stderr io.Writer) int {
	args = reorderFlagsBeforePositional(args, map[string]bool{"json": true})
	fs := flag.NewFlagSet("doc history", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", "", "knote server base URL (default KNOTE_ENDPOINT)")
	token := fs.String("token", "", "bearer JWT token (default KNOTE_TOKEN)")
	kb := fs.String("kb", "", "optional target knowledge base ID (default KNOTE_KB)")
	limit := fs.Int("limit", 0, "maximum number of revisions to return")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: knote doc history <path> [--limit N] [--endpoint URL] [--token TOK] [--json]")
		return 2
	}
	if *limit < 0 {
		fmt.Fprintln(stderr, "--limit must be >= 0")
		return 2
	}
	client, err := newRemoteClient(*endpoint, *token, defaultRemoteTimeout, true)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	client.kb = resolveKBFlag(*kb)
	q := url.Values{}
	q.Set("path", fs.Arg(0))
	if *limit > 0 {
		q.Set("limit", strconv.Itoa(*limit))
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultRemoteTimeout)
	defer cancel()
	_, raw, err := client.do(ctx, http.MethodGet, "/v1/documents:revisions", q, "", nil, nil)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var res authorized.ListRevisionsResult
	if err := json.Unmarshal(raw, &res); err != nil {
		fmt.Fprintf(stderr, "decode response: %v\n", err)
		return 1
	}
	if *jsonOut {
		return writeCLIJSON(stdout, stderr, res)
	}
	for _, r := range res.Revisions {
		fmt.Fprintf(stdout, "rev=%d  op=%s  etag=%s  by=%s  at=%s  title=%q\n",
			r.Revision, r.Operation, r.ETag, r.UpdatedBy, r.CreatedAt.UTC().Format(time.RFC3339), r.Title)
	}
	return 0
}

func runDocRestore(args []string, stdout, stderr io.Writer) int {
	args = reorderFlagsBeforePositional(args, map[string]bool{"json": true})
	fs := flag.NewFlagSet("doc restore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", "", "knote server base URL (default KNOTE_ENDPOINT)")
	token := fs.String("token", "", "bearer JWT token (default KNOTE_TOKEN)")
	kb := fs.String("kb", "", "optional target knowledge base ID (default KNOTE_KB)")
	revision := fs.Int64("revision", 0, "historical revision number to restore")
	ifMatch := fs.String("if-match", "", "optional optimistic concurrency ETag")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 || *revision <= 0 {
		fmt.Fprintln(stderr, "usage: knote doc restore <path> --revision N [--if-match ETAG] [--endpoint URL] [--token TOK] [--json]")
		return 2
	}
	client, err := newRemoteClient(*endpoint, *token, defaultRemoteTimeout, true)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	client.kb = resolveKBFlag(*kb)
	payload, err := json.Marshal(struct {
		Path     string `json:"path"`
		Revision int64  `json:"revision"`
		IfMatch  string `json:"if_match,omitempty"`
	}{
		Path:     fs.Arg(0),
		Revision: *revision,
		IfMatch:  strings.TrimSpace(*ifMatch),
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultRemoteTimeout)
	defer cancel()
	_, raw, err := client.do(ctx, http.MethodPost, "/v1/documents:restore", nil, "application/json", payload, nil)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var res authorized.PutDocumentResult
	if err := json.Unmarshal(raw, &res); err != nil {
		fmt.Fprintf(stderr, "decode response: %v\n", err)
		return 1
	}
	if *jsonOut {
		return writeCLIJSON(stdout, stderr, res)
	}
	fmt.Fprintf(stdout, "restored %s to rev=%d etag=%s\n", res.Path, *revision, res.ETag)
	return 0
}

func runDocPut(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	args = reorderFlagsBeforePositional(args, map[string]bool{
		"json":        true,
		"stdin":       true,
		"create-only": true,
	})
	fs := flag.NewFlagSet("doc put", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", "", "knote server base URL (default KNOTE_ENDPOINT)")
	token := fs.String("token", "", "bearer JWT token (default KNOTE_TOKEN)")
	kb := fs.String("kb", "", "optional target knowledge base ID (default KNOTE_KB)")
	filePath := fs.String("file", "", "read Markdown content from local file")
	contentFlag := fs.String("content", "", "inline Markdown content")
	fromStdin := fs.Bool("stdin", false, "read Markdown content from stdin")
	ifMatch := fs.String("if-match", "", "optional optimistic concurrency ETag")
	createOnly := fs.Bool("create-only", false, "fail with conflict if document already exists")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: knote doc put <path> (--file FILE | --content TEXT | --stdin) [flags]")
		return 2
	}
	contentSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "content" {
			contentSet = true
		}
	})
	sources := 0
	if strings.TrimSpace(*filePath) != "" {
		sources++
	}
	if contentSet {
		sources++
	}
	if *fromStdin {
		sources++
	}
	if sources != 1 {
		fmt.Fprintln(stderr, "exactly one of --file, --content, or --stdin is required")
		return 2
	}

	var content string
	switch {
	case strings.TrimSpace(*filePath) != "":
		b, err := os.ReadFile(*filePath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		content = string(b)
	case *fromStdin:
		if stdin == nil {
			fmt.Fprintln(stderr, "stdin is unavailable")
			return 1
		}
		b, err := io.ReadAll(io.LimitReader(stdin, maxRemoteResponseSize))
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		content = string(b)
	default:
		content = *contentFlag
	}

	client, err := newRemoteClient(*endpoint, *token, defaultRemoteTimeout, true)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	client.kb = resolveKBFlag(*kb)
	payload, err := json.Marshal(struct {
		Content    string `json:"content"`
		IfMatch    string `json:"if_match,omitempty"`
		CreateOnly bool   `json:"create_only,omitempty"`
	}{
		Content:    content,
		IfMatch:    strings.TrimSpace(*ifMatch),
		CreateOnly: *createOnly,
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultRemoteTimeout)
	defer cancel()
	_, raw, err := client.do(ctx, http.MethodPut, escapeDocURLPath(fs.Arg(0)), nil, "application/json", payload, nil)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var res authorized.PutDocumentResult
	if err := json.Unmarshal(raw, &res); err != nil {
		fmt.Fprintf(stderr, "decode response: %v\n", err)
		return 1
	}
	if *jsonOut {
		return writeCLIJSON(stdout, stderr, res)
	}
	action := "updated"
	if res.Created {
		action = "created"
	}
	fmt.Fprintf(stdout, "%s %s etag=%s rev=%d\n", action, res.Path, res.ETag, res.CatalogRevision)
	return 0
}

func runDocPatch(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	args = reorderFlagsBeforePositional(args, map[string]bool{
		"json":        true,
		"stdin":       true,
		"replace-all": true,
	})
	fs := flag.NewFlagSet("doc patch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", "", "knote server base URL (default KNOTE_ENDPOINT)")
	token := fs.String("token", "", "bearer JWT token (default KNOTE_TOKEN)")
	kb := fs.String("kb", "", "optional target knowledge base ID (default KNOTE_KB)")
	heading := fs.String("heading", "", "heading path or unique section title to replace")
	filePath := fs.String("file", "", "read replacement section Markdown from local file (with --heading)")
	contentFlag := fs.String("content", "", "inline replacement section Markdown (with --heading; empty string deletes section)")
	fromStdin := fs.Bool("stdin", false, "read replacement section Markdown from stdin (with --heading)")
	oldText := fs.String("old", "", "exact text snippet to replace (edits mode)")
	newText := fs.String("new", "", "replacement text snippet (edits mode)")
	replaceAll := fs.Bool("replace-all", false, "replace every occurrence of --old instead of requiring a unique match")
	ifMatch := fs.String("if-match", "", "optional optimistic concurrency ETag")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: knote doc patch <path> (--heading H [--file F|--content T|--stdin] | --old OLD --new NEW [--replace-all]) [flags]")
		return 2
	}

	var contentSet, oldSet, newSet bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "content":
			contentSet = true
		case "old":
			oldSet = true
		case "new":
			newSet = true
		}
	})

	trimmedHeading := strings.TrimSpace(*heading)
	hasHeading := trimmedHeading != ""
	hasEdits := oldSet || newSet || *replaceAll
	if hasHeading == hasEdits {
		fmt.Fprintln(stderr, "specify either --heading (section mode) or --old/--new (edits mode)")
		return 2
	}

	payload := map[string]any{}
	if hasHeading {
		sources := 0
		if strings.TrimSpace(*filePath) != "" {
			sources++
		}
		if contentSet {
			sources++
		}
		if *fromStdin {
			sources++
		}
		if sources > 1 {
			fmt.Fprintln(stderr, "at most one of --file, --content, or --stdin may be specified with --heading")
			return 2
		}
		var sectionContent string
		switch {
		case strings.TrimSpace(*filePath) != "":
			b, err := os.ReadFile(*filePath)
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			sectionContent = string(b)
		case *fromStdin:
			if stdin == nil {
				fmt.Fprintln(stderr, "stdin is unavailable")
				return 1
			}
			b, err := io.ReadAll(io.LimitReader(stdin, maxRemoteResponseSize))
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			sectionContent = string(b)
		case contentSet:
			sectionContent = *contentFlag
		default:
			fmt.Fprintln(stderr, "with --heading, provide --content, --file, or --stdin (pass --content \"\" to delete the section)")
			return 2
		}
		payload["heading"] = trimmedHeading
		payload["content"] = sectionContent
	} else {
		if !oldSet || *oldText == "" || !newSet {
			fmt.Fprintln(stderr, "edits mode requires non-empty --old and --new")
			return 2
		}
		payload["edits"] = []authorized.DocumentTextEdit{{
			OldText:    *oldText,
			NewText:    *newText,
			ReplaceAll: *replaceAll,
		}}
	}
	if strings.TrimSpace(*ifMatch) != "" {
		payload["if_match"] = strings.TrimSpace(*ifMatch)
	}

	client, err := newRemoteClient(*endpoint, *token, defaultRemoteTimeout, true)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	client.kb = resolveKBFlag(*kb)
	encoded, err := json.Marshal(payload)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultRemoteTimeout)
	defer cancel()
	_, raw, err := client.do(ctx, http.MethodPatch, escapeDocURLPath(fs.Arg(0)), nil, "application/json", encoded, nil)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var res authorized.PutDocumentResult
	if err := json.Unmarshal(raw, &res); err != nil {
		fmt.Fprintf(stderr, "decode response: %v\n", err)
		return 1
	}
	if *jsonOut {
		return writeCLIJSON(stdout, stderr, res)
	}
	fmt.Fprintf(stdout, "patched %s etag=%s rev=%d\n", res.Path, res.ETag, res.CatalogRevision)
	return 0
}

func runDocDelete(args []string, stdout, stderr io.Writer) int {
	args = reorderFlagsBeforePositional(args, map[string]bool{"json": true})
	fs := flag.NewFlagSet("doc rm", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", "", "knote server base URL (default KNOTE_ENDPOINT)")
	token := fs.String("token", "", "bearer JWT token (default KNOTE_TOKEN)")
	kb := fs.String("kb", "", "optional target knowledge base ID (default KNOTE_KB)")
	ifMatch := fs.String("if-match", "", "optional optimistic concurrency ETag")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: knote doc rm <path> [--if-match ETAG] [flags]")
		return 2
	}
	client, err := newRemoteClient(*endpoint, *token, defaultRemoteTimeout, true)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	client.kb = resolveKBFlag(*kb)
	headers := map[string]string{}
	if strings.TrimSpace(*ifMatch) != "" {
		headers["If-Match"] = strings.TrimSpace(*ifMatch)
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultRemoteTimeout)
	defer cancel()
	_, raw, err := client.do(ctx, http.MethodDelete, escapeDocURLPath(fs.Arg(0)), nil, "", nil, headers)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var res authorized.DeleteDocumentResult
	if err := json.Unmarshal(raw, &res); err != nil {
		fmt.Fprintf(stderr, "decode response: %v\n", err)
		return 1
	}
	if *jsonOut {
		return writeCLIJSON(stdout, stderr, res)
	}
	fmt.Fprintf(stdout, "deleted %s rev=%d epoch=%d\n", res.Path, res.CatalogRevision, res.AuthzEpoch)
	return 0
}

func runDocMove(args []string, stdout, stderr io.Writer) int {
	args = reorderFlagsBeforePositional(args, map[string]bool{"json": true})
	fs := flag.NewFlagSet("doc mv", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", "", "knote server base URL (default KNOTE_ENDPOINT)")
	token := fs.String("token", "", "bearer JWT token (default KNOTE_TOKEN)")
	kb := fs.String("kb", "", "optional target knowledge base ID (default KNOTE_KB)")
	ifMatch := fs.String("if-match", "", "optional optimistic concurrency ETag")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(stderr, "usage: knote doc mv <from-path> <to-path> [--if-match ETAG] [flags]")
		return 2
	}
	client, err := newRemoteClient(*endpoint, *token, defaultRemoteTimeout, true)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	client.kb = resolveKBFlag(*kb)
	payload, err := json.Marshal(struct {
		FromPath string `json:"from_path"`
		ToPath   string `json:"to_path"`
		IfMatch  string `json:"if_match,omitempty"`
	}{
		FromPath: fs.Arg(0),
		ToPath:   fs.Arg(1),
		IfMatch:  strings.TrimSpace(*ifMatch),
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultRemoteTimeout)
	defer cancel()
	_, raw, err := client.do(ctx, http.MethodPost, "/v1/documents:move", nil, "application/json", payload, nil)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var res authorized.PutDocumentResult
	if err := json.Unmarshal(raw, &res); err != nil {
		fmt.Fprintf(stderr, "decode response: %v\n", err)
		return 1
	}
	if *jsonOut {
		return writeCLIJSON(stdout, stderr, res)
	}
	fmt.Fprintf(stdout, "moved %s -> %s etag=%s rev=%d\n", fs.Arg(0), res.Path, res.ETag, res.CatalogRevision)
	return 0
}

func runPermCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printPermUsage(stdout)
		return 0
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "get":
		return runPermGet(rest, stdout, stderr)
	case "grant":
		return runPermMutate(rest, true, false, stdout, stderr)
	case "revoke":
		return runPermMutate(rest, false, false, stdout, stderr)
	case "restrict":
		return runPermMutate(rest, true, true, stdout, stderr)
	case "unrestrict":
		return runPermMutate(rest, false, true, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown perm subcommand %q\n\n", sub)
		printPermUsage(stderr)
		return 2
	}
}

func printPermUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  knote perm get --type <organization|group|knowledge_base|folder|document> [--target <id-or-path>] [--endpoint URL] [--token TOK] [--json]
  knote perm grant --type <...> [--target <...>] --relation <rel> --subject <subj> [--endpoint URL] [--token TOK] [--json]
  knote perm revoke --type <...> [--target <...>] --relation <rel> --subject <subj> [--endpoint URL] [--token TOK] [--json]
  knote perm restrict --type <folder|document> --target <path> [--endpoint URL] [--token TOK] [--json]
  knote perm unrestrict --type <folder|document> --target <path> [--endpoint URL] [--token TOK] [--json]
`)
}

func runPermGet(args []string, stdout, stderr io.Writer) int {
	args = reorderFlagsBeforePositional(args, map[string]bool{"json": true})
	fs := flag.NewFlagSet("perm get", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", "", "knote server base URL (default KNOTE_ENDPOINT)")
	token := fs.String("token", "", "bearer JWT token (default KNOTE_TOKEN)")
	kb := fs.String("kb", "", "optional target knowledge base ID (default KNOTE_KB)")
	targetType := fs.String("type", "", "target type: organization, group, knowledge_base, folder, document")
	target := fs.String("target", "", "target identifier or path")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if strings.TrimSpace(*targetType) == "" {
		fmt.Fprintln(stderr, "--type is required")
		return 2
	}
	client, err := newRemoteClient(*endpoint, *token, defaultRemoteTimeout, true)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	client.kb = resolveKBFlag(*kb)
	q := url.Values{}
	q.Set("target_type", strings.TrimSpace(*targetType))
	if strings.TrimSpace(*target) != "" {
		q.Set("target", strings.TrimSpace(*target))
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultRemoteTimeout)
	defer cancel()
	_, raw, err := client.do(ctx, http.MethodGet, "/v1/permissions", q, "", nil, nil)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var res authorized.PermissionsResult
	if err := json.Unmarshal(raw, &res); err != nil {
		fmt.Fprintf(stderr, "decode response: %v\n", err)
		return 1
	}
	if *jsonOut {
		return writeCLIJSON(stdout, stderr, res)
	}
	fmt.Fprintf(stdout, "object=%s restricted=%t grants=%d epoch=%d\n", res.ObjectRef, res.Restricted, len(res.Grants), res.AuthzEpoch)
	for _, g := range res.Grants {
		fmt.Fprintf(stdout, "  %s  %s\n", g.Relation, g.Subject)
	}
	return 0
}

func runPermMutate(args []string, isGrant bool, isRestrictShortcut bool, stdout, stderr io.Writer) int {
	args = reorderFlagsBeforePositional(args, map[string]bool{"json": true})
	name := "perm grant"
	if !isGrant && !isRestrictShortcut {
		name = "perm revoke"
	} else if isGrant && isRestrictShortcut {
		name = "perm restrict"
	} else if !isGrant && isRestrictShortcut {
		name = "perm unrestrict"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", "", "knote server base URL (default KNOTE_ENDPOINT)")
	token := fs.String("token", "", "bearer JWT token (default KNOTE_TOKEN)")
	kb := fs.String("kb", "", "optional target knowledge base ID (default KNOTE_KB)")
	targetType := fs.String("type", "", "target type")
	target := fs.String("target", "", "target identifier or path")
	var relation, subject *string
	if !isRestrictShortcut {
		relation = fs.String("relation", "", "relation name (admin, manager, editor, viewer, member, restricted)")
		subject = fs.String("subject", "", "subject ref (user:<id>, group:<id>#member, or user:*)")
	}
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if strings.TrimSpace(*targetType) == "" {
		fmt.Fprintln(stderr, "--type is required")
		return 2
	}
	var rel, subj string
	if isRestrictShortcut {
		rel = authz.RelationRestricted
		subj = authz.TypeUser + ":*"
	} else {
		rel = strings.TrimSpace(*relation)
		subj = strings.TrimSpace(*subject)
		if rel == "" || subj == "" {
			fmt.Fprintln(stderr, "--relation and --subject are required")
			return 2
		}
	}

	client, err := newRemoteClient(*endpoint, *token, defaultRemoteTimeout, true)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	client.kb = resolveKBFlag(*kb)
	reqBody := authorized.UpdatePermissionsRequest{
		TargetType: strings.TrimSpace(*targetType),
		Target:     strings.TrimSpace(*target),
	}
	entry := authorized.PermissionGrantInput{Relation: rel, Subject: subj}
	if isGrant {
		reqBody.Grants = []authorized.PermissionGrantInput{entry}
	} else {
		reqBody.Revokes = []authorized.PermissionGrantInput{entry}
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultRemoteTimeout)
	defer cancel()
	_, raw, err := client.do(ctx, http.MethodPost, "/v1/permissions", nil, "application/json", payload, nil)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var res authorized.PermissionsResult
	if err := json.Unmarshal(raw, &res); err != nil {
		fmt.Fprintf(stderr, "decode response: %v\n", err)
		return 1
	}
	if *jsonOut {
		return writeCLIJSON(stdout, stderr, res)
	}
	fmt.Fprintf(stdout, "object=%s restricted=%t grants=%d epoch=%d\n", res.ObjectRef, res.Restricted, len(res.Grants), res.AuthzEpoch)
	return 0
}

type syncReport struct {
	Prefix           string   `json:"prefix,omitempty"`
	DryRun           bool     `json:"dry_run"`
	Created          []string `json:"created"`
	Updated          []string `json:"updated"`
	Unchanged        []string `json:"unchanged"`
	Deleted          []string `json:"deleted"`
	RateLimitRetries int      `json:"rate_limit_retries,omitempty"`
}

type localSyncFile struct {
	remotePath string
	content    string
	digest     string
}

func runSyncCommand(args []string, stdout, stderr io.Writer) int {
	args = reorderFlagsBeforePositional(args, map[string]bool{
		"delete":  true,
		"dry-run": true,
		"json":    true,
	})
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", "", "knote server base URL (default KNOTE_ENDPOINT)")
	token := fs.String("token", "", "bearer JWT token (default KNOTE_TOKEN)")
	kb := fs.String("kb", "", "optional target knowledge base ID (default KNOTE_KB)")
	prefix := fs.String("prefix", "", "optional remote folder prefix (e.g. eng/handbook)")
	deleteExtra := fs.Bool("delete", false, "delete remote documents under --prefix that do not exist locally")
	dryRun := fs.Bool("dry-run", false, "plan sync operations without mutating remote server")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: knote sync [--prefix FOLDER] [--delete] [--dry-run] [--endpoint URL] [--token TOK] [--json] <local-dir>")
		return 2
	}

	localDir, err := filepath.Abs(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	info, err := os.Lstat(localDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		fmt.Fprintf(stderr, "sync root %q must be a real directory\n", localDir)
		return 1
	}

	cleanPrefix := ""
	if strings.TrimSpace(*prefix) != "" {
		relFolder, _, err := controlstore.NormalizeFolderPath(*prefix)
		if err != nil {
			fmt.Fprintf(stderr, "invalid --prefix: %v\n", err)
			return 2
		}
		cleanPrefix = relFolder
	}

	localFiles, err := collectLocalSyncFiles(localDir, cleanPrefix)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	client, err := newRemoteClient(*endpoint, *token, defaultRemoteTimeout, true)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	client.kb = resolveKBFlag(*kb)
	client.maxRateLimitRetries = defaultSyncRateLimitRetries
	client.maxRetryWait = defaultRateLimitMaxRetryWait

	ctx, cancel := context.WithTimeout(context.Background(), defaultSyncTimeout)
	defer cancel()

	q := url.Values{}
	if cleanPrefix != "" {
		q.Set("prefix", cleanPrefix)
	}
	_, rawList, err := client.do(ctx, http.MethodGet, "/v1/documents", q, "", nil, nil)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var remoteList authorized.ListDocumentsResult
	if err := json.Unmarshal(rawList, &remoteList); err != nil {
		fmt.Fprintf(stderr, "decode remote document list: %v\n", err)
		return 1
	}
	remoteByPath := make(map[string]authorized.DocumentSummary, len(remoteList.Documents))
	for _, doc := range remoteList.Documents {
		remoteByPath[doc.Path] = doc
	}

	report := syncReport{
		Prefix:    cleanPrefix,
		DryRun:    *dryRun,
		Created:   make([]string, 0),
		Updated:   make([]string, 0),
		Unchanged: make([]string, 0),
		Deleted:   make([]string, 0),
	}

	localSet := make(map[string]struct{}, len(localFiles))
	for _, lf := range localFiles {
		localSet[lf.remotePath] = struct{}{}
		remoteDoc, exists := remoteByPath[lf.remotePath]
		if !exists {
			if !*dryRun {
				payload, err := json.Marshal(struct {
					Content    string `json:"content"`
					CreateOnly bool   `json:"create_only"`
				}{
					Content:    lf.content,
					CreateOnly: true,
				})
				if err != nil {
					fmt.Fprintln(stderr, err)
					return 1
				}
				if _, _, err := client.do(ctx, http.MethodPut, escapeDocURLPath(lf.remotePath), nil, "application/json", payload, nil); err != nil {
					fmt.Fprintf(stderr, "create %s: %v\n", lf.remotePath, err)
					return 1
				}
			}
			report.Created = append(report.Created, lf.remotePath)
			continue
		}
		if remoteDoc.ContentDigest != "" && remoteDoc.ContentDigest == lf.digest {
			report.Unchanged = append(report.Unchanged, lf.remotePath)
			continue
		}
		if !*dryRun {
			payload, err := json.Marshal(struct {
				Content string `json:"content"`
				IfMatch string `json:"if_match,omitempty"`
			}{
				Content: lf.content,
				IfMatch: remoteDoc.ETag,
			})
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			if _, _, err := client.do(ctx, http.MethodPut, escapeDocURLPath(lf.remotePath), nil, "application/json", payload, nil); err != nil {
				fmt.Fprintf(stderr, "update %s: %v\n", lf.remotePath, err)
				return 1
			}
		}
		report.Updated = append(report.Updated, lf.remotePath)
	}

	if *deleteExtra {
		remotePaths := make([]string, 0, len(remoteByPath))
		for p := range remoteByPath {
			remotePaths = append(remotePaths, p)
		}
		sort.Strings(remotePaths)
		for _, p := range remotePaths {
			if _, keep := localSet[p]; keep {
				continue
			}
			if !*dryRun {
				headers := map[string]string{"If-Match": remoteByPath[p].ETag}
				if _, _, err := client.do(ctx, http.MethodDelete, escapeDocURLPath(p), nil, "", nil, headers); err != nil {
					fmt.Fprintf(stderr, "delete %s: %v\n", p, err)
					return 1
				}
			}
			report.Deleted = append(report.Deleted, p)
		}
	}

	report.RateLimitRetries = client.rateLimitRetries
	if *jsonOut {
		return writeCLIJSON(stdout, stderr, report)
	}
	if report.RateLimitRetries > 0 {
		fmt.Fprintf(stdout, "created=%d updated=%d unchanged=%d deleted=%d dry_run=%t retries=%d\n",
			len(report.Created), len(report.Updated), len(report.Unchanged), len(report.Deleted), report.DryRun, report.RateLimitRetries)
		return 0
	}
	fmt.Fprintf(stdout, "created=%d updated=%d unchanged=%d deleted=%d dry_run=%t\n",
		len(report.Created), len(report.Updated), len(report.Unchanged), len(report.Deleted), report.DryRun)
	return 0
}

func collectLocalSyncFiles(rootDir, remotePrefix string) ([]localSyncFile, error) {
	var files []localSyncFile
	var walk func(absDir, relDir string) error
	walk = func(absDir, relDir string) error {
		entries, err := os.ReadDir(absDir)
		if err != nil {
			return err
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			name := entry.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			fullPath := filepath.Join(absDir, name)
			info, err := os.Lstat(fullPath)
			if err != nil {
				return err
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("sync refuses symlink %q", fullPath)
			}
			childRel := name
			if relDir != "" {
				childRel = relDir + "/" + name
			}
			if info.IsDir() {
				if err := walk(fullPath, childRel); err != nil {
					return err
				}
				continue
			}
			ext := strings.ToLower(path.Ext(name))
			if ext != ".md" && ext != ".txt" {
				continue
			}
			raw, err := os.ReadFile(fullPath)
			if err != nil {
				return err
			}
			content := string(raw)
			if strings.TrimSpace(content) == "" {
				return fmt.Errorf("sync file %q is empty", childRel)
			}
			joined := filepath.ToSlash(childRel)
			if remotePrefix != "" {
				joined = remotePrefix + "/" + joined
			}
			_, displayPath, _, err := controlstore.NormalizeDocumentPath(joined)
			if err != nil {
				return fmt.Errorf("sync path %q: %w", childRel, err)
			}
			files = append(files, localSyncFile{
				remotePath: displayPath,
				content:    content,
				digest:     string(protocol.NewContentDigest(content)),
			})
		}
		return nil
	}
	if err := walk(rootDir, ""); err != nil {
		return nil, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].remotePath < files[j].remotePath })
	return files, nil
}
