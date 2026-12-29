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
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/zzqDeco/knote/internal/protocol"
)

type localPullFile struct {
	absPath string
	digest  string
}

func runPullCommand(args []string, stdout, stderr io.Writer) int {
	args = reorderFlagsBeforePositional(args, map[string]bool{
		"delete":  true,
		"dry-run": true,
		"json":    true,
	})
	fs := flag.NewFlagSet("pull", flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoint := fs.String("endpoint", "", "knote server base URL (default KNOTE_ENDPOINT)")
	token := fs.String("token", "", "bearer PAT or JWT token (default KNOTE_TOKEN)")
	kb := fs.String("kb", "", "optional target knowledge base ID (default KNOTE_KB)")
	prefix := fs.String("prefix", "", "optional remote folder prefix (e.g. eng/handbook)")
	deleteExtra := fs.Bool("delete", false, "delete local .md/.txt files under <local-dir> absent from remote")
	dryRun := fs.Bool("dry-run", false, "plan pull operations without mutating local files")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: knote pull [--prefix FOLDER] [--delete] [--dry-run] [--kb KB] [--endpoint URL] [--token TOK] [--json] <local-dir>")
		return 2
	}

	localDir, err := filepath.Abs(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	rootExists, err := validatePullRootDir(localDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	cleanPrefix := ""
	if strings.TrimSpace(*prefix) != "" {
		relFolder, _, err := protocol.NormalizeFolderPath(*prefix)
		if err != nil {
			fmt.Fprintf(stderr, "invalid --prefix: %v\n", err)
			return 2
		}
		cleanPrefix = relFolder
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
	var remoteList cliListDocumentsResult
	if err := json.Unmarshal(rawList, &remoteList); err != nil {
		fmt.Fprintf(stderr, "decode remote document list: %v\n", err)
		return 1
	}

	localByRemote := make(map[string]localPullFile)
	if rootExists {
		localByRemote, err = collectLocalPullFiles(localDir, cleanPrefix)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}

	type pullTarget struct {
		remotePath string
		relSlash   string
		targetAbs  string
		summary    cliDocumentSummary
	}
	targets := make([]pullTarget, 0, len(remoteList.Documents))
	remoteSet := make(map[string]struct{}, len(remoteList.Documents))
	for _, doc := range remoteList.Documents {
		_, displayPath, _, err := protocol.NormalizeDocumentPath(doc.Path)
		if err != nil {
			fmt.Fprintf(stderr, "invalid remote document path %q: %v\n", doc.Path, err)
			return 1
		}
		relSlash := displayPath
		if cleanPrefix != "" {
			if !strings.HasPrefix(displayPath, cleanPrefix+"/") {
				continue
			}
			relSlash = strings.TrimPrefix(displayPath, cleanPrefix+"/")
		}
		ext := strings.ToLower(path.Ext(relSlash))
		if ext != ".md" && ext != ".txt" {
			continue
		}
		targetAbs, err := safeJoinUnderRoot(localDir, relSlash)
		if err != nil {
			fmt.Fprintf(stderr, "unsafe pull destination for %q: %v\n", displayPath, err)
			return 1
		}
		if _, dup := remoteSet[displayPath]; dup {
			continue
		}
		remoteSet[displayPath] = struct{}{}
		targets = append(targets, pullTarget{
			remotePath: displayPath,
			relSlash:   relSlash,
			targetAbs:  targetAbs,
			summary:    doc,
		})
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].remotePath < targets[j].remotePath })

	report := syncReport{
		Prefix:    cleanPrefix,
		DryRun:    *dryRun,
		Created:   make([]string, 0),
		Updated:   make([]string, 0),
		Unchanged: make([]string, 0),
		Deleted:   make([]string, 0),
	}

	for _, t := range targets {
		lf, existsLocally := localByRemote[t.remotePath]
		if existsLocally && t.summary.ContentDigest != "" && lf.digest == t.summary.ContentDigest {
			report.Unchanged = append(report.Unchanged, t.remotePath)
			continue
		}
		if !*dryRun {
			_, rawDoc, err := client.do(ctx, http.MethodGet, escapeDocURLPath(t.remotePath), nil, "", nil, nil)
			if err != nil {
				fmt.Fprintf(stderr, "download %s: %v\n", t.remotePath, err)
				return 1
			}
			var readRes cliReadDocumentResult
			if err := json.Unmarshal(rawDoc, &readRes); err != nil {
				fmt.Fprintf(stderr, "decode %s: %v\n", t.remotePath, err)
				return 1
			}
			gotDigest := string(protocol.NewContentDigest(readRes.Content))
			if readRes.ContentDigest != "" && gotDigest != readRes.ContentDigest {
				fmt.Fprintf(stderr, "digest mismatch for %s: got %s want %s\n", t.remotePath, gotDigest, readRes.ContentDigest)
				return 1
			}
			if err := atomicWritePullFile(localDir, t.targetAbs, readRes.Content); err != nil {
				fmt.Fprintf(stderr, "write %s: %v\n", t.remotePath, err)
				return 1
			}
		}
		if existsLocally {
			report.Updated = append(report.Updated, t.remotePath)
		} else {
			report.Created = append(report.Created, t.remotePath)
		}
	}

	if *deleteExtra {
		localKeys := make([]string, 0, len(localByRemote))
		for k := range localByRemote {
			localKeys = append(localKeys, k)
		}
		sort.Strings(localKeys)
		for _, remotePath := range localKeys {
			if _, keep := remoteSet[remotePath]; keep {
				continue
			}
			if !*dryRun {
				lf := localByRemote[remotePath]
				info, err := os.Lstat(lf.absPath)
				if err != nil {
					fmt.Fprintf(stderr, "delete %s: %v\n", remotePath, err)
					return 1
				}
				if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
					fmt.Fprintf(stderr, "pull refuses to delete non-regular file %q\n", lf.absPath)
					return 1
				}
				if err := os.Remove(lf.absPath); err != nil {
					fmt.Fprintf(stderr, "delete %s: %v\n", remotePath, err)
					return 1
				}
			}
			report.Deleted = append(report.Deleted, remotePath)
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

func validatePullRootDir(localDir string) (exists bool, err error) {
	info, err := os.Lstat(localDir)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return false, fmt.Errorf("pull root %q must be a real directory", localDir)
		}
		return true, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	// Walk upward to verify the nearest existing ancestor is not a symlink or file.
	cur := filepath.Dir(localDir)
	for {
		aInfo, aErr := os.Lstat(cur)
		if aErr == nil {
			if aInfo.Mode()&os.ModeSymlink != 0 || !aInfo.IsDir() {
				return false, fmt.Errorf("pull ancestor %q must be a real directory", cur)
			}
			return false, nil
		}
		if !errors.Is(aErr, os.ErrNotExist) {
			return false, aErr
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return false, fmt.Errorf("pull root %q has no existing ancestor", localDir)
		}
		cur = parent
	}
}

func safeJoinUnderRoot(rootDir, relSlash string) (string, error) {
	cleaned := path.Clean("/" + relSlash)
	cleaned = strings.TrimPrefix(cleaned, "/")
	if cleaned == "" || cleaned == "." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("invalid relative path %q", relSlash)
	}
	joined := filepath.Join(rootDir, filepath.FromSlash(cleaned))
	rel, err := filepath.Rel(rootDir, joined)
	if err != nil {
		return "", err
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("path %q escapes pull root", relSlash)
	}
	return joined, nil
}

func collectLocalPullFiles(rootDir, remotePrefix string) (map[string]localPullFile, error) {
	files := make(map[string]localPullFile)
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
				return fmt.Errorf("pull refuses symlink %q", fullPath)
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
			joined := filepath.ToSlash(childRel)
			if remotePrefix != "" {
				joined = remotePrefix + "/" + joined
			}
			_, displayPath, _, err := protocol.NormalizeDocumentPath(joined)
			if err != nil {
				return fmt.Errorf("local pull path %q: %w", childRel, err)
			}
			files[displayPath] = localPullFile{
				absPath: fullPath,
				digest:  string(protocol.NewContentDigest(string(raw))),
			}
		}
		return nil
	}
	if err := walk(rootDir, ""); err != nil {
		return nil, err
	}
	return files, nil
}

func atomicWritePullFile(rootDir, targetAbs, content string) error {
	rel, err := filepath.Rel(rootDir, targetAbs)
	if err != nil {
		return err
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	cur := rootDir
	if _, err := os.Lstat(rootDir); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(rootDir, 0o755); err != nil {
			return err
		}
	}
	for i := 0; i < len(parts)-1; i++ {
		cur = filepath.Join(cur, parts[i])
		info, err := os.Lstat(cur)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return fmt.Errorf("pull refuses non-directory or symlink %q", cur)
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Mkdir(cur, 0o755); err != nil {
			return err
		}
	}
	if info, err := os.Lstat(targetAbs); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("pull refuses symlink or non-regular target %q", targetAbs)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	parentDir := filepath.Dir(targetAbs)
	tmp, err := os.CreateTemp(parentDir, ".knote-pull-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o644); err != nil {
		return err
	}
	if _, err := tmp.WriteString(content); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetAbs); err != nil {
		return err
	}
	cleanup = false
	return nil
}
