package local

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/internal/repository"
)

type Store struct {
	workspace          string
	beforePointerWrite func(protocol.ArtifactCurrentPointer) error
}

func New(workspace string) Store {
	return Store{workspace: workspace}
}

func (s Store) Config(ctx context.Context) (repository.Config, error) {
	if err := ctx.Err(); err != nil {
		return repository.Config{}, err
	}
	return loadConfigOrDefault(s.workspace)
}

func (s Store) ListSources(ctx context.Context) ([]repository.Source, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root := filepath.Join(s.workspace, "sources")
	var sources []repository.Source
	if err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".md" && ext != ".txt" {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(s.workspace, path)
		if err != nil {
			return err
		}
		sources = append(sources, repository.Source{
			Path:    filepath.ToSlash(rel),
			Size:    info.Size(),
			ModTime: info.ModTime().UTC(),
		})
		return nil
	}); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	sort.Slice(sources, func(i, j int) bool { return sources[i].Path < sources[j].Path })
	return sources, nil
}

func (s Store) ReadSource(ctx context.Context, path string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fullPath, err := s.workspacePath(path)
	if err != nil {
		return nil, err
	}
	resolvedPath, err := s.resolveSourcePath(fullPath)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(resolvedPath)
}

func (s Store) Status(ctx context.Context) (repository.Status, error) {
	if err := ctx.Err(); err != nil {
		return repository.Status{}, err
	}
	store := gitClient{workspace: s.workspace}
	raw, err := store.Status(ctx)
	if err != nil {
		return repository.Status{}, err
	}
	return repository.Status{
		Branch: store.Branch(ctx),
		Dirty:  store.Dirty(ctx),
		Raw:    raw,
	}, nil
}

func (s Store) workspacePath(path string) (string, error) {
	path = filepath.Clean(filepath.FromSlash(strings.TrimSpace(path)))
	if path == "." || filepath.IsAbs(path) || strings.HasPrefix(path, ".."+string(filepath.Separator)) || path == ".." {
		return "", fmt.Errorf("path must stay inside workspace: %s", path)
	}
	slashed := filepath.ToSlash(path)
	if slashed != "sources" && !strings.HasPrefix(slashed, "sources/") {
		return "", fmt.Errorf("source path must be under sources/: %s", slashed)
	}
	return filepath.Join(s.workspace, path), nil
}

func (s Store) resolveSourcePath(path string) (string, error) {
	resolvedWorkspace, err := filepath.EvalSymlinks(s.workspace)
	if err != nil {
		return "", err
	}
	resolvedPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(resolvedWorkspace, resolvedPath)
	if err != nil {
		return "", err
	}
	if rel == "." || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("source path resolves outside workspace: %s", path)
	}
	slashed := filepath.ToSlash(rel)
	if slashed != "sources" && !strings.HasPrefix(slashed, "sources/") {
		return "", fmt.Errorf("source path resolves outside sources/: %s", slashed)
	}
	return resolvedPath, nil
}
