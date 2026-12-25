package local

import (
	"errors"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"

	"github.com/zzqDeco/knote/internal/repository"
)

func defaultConfig(workspace string) repository.Config {
	return repository.Config{
		Workspace: workspace,
		Knowledge: repository.KnowledgeConfig{
			Namespace: "KnoteKB",
		},
	}
}

func loadConfigOrDefault(workspace string) (repository.Config, error) {
	cfg := defaultConfig(workspace)
	path := filepath.Join(workspace, ".knote", "config.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return cfg, err
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, err
	}
	return normalizeConfig(cfg, workspace), nil
}

func normalizeConfig(cfg repository.Config, workspace string) repository.Config {
	if cfg.Workspace == "" {
		cfg.Workspace = workspace
	}
	if cfg.Knowledge.Namespace == "" {
		cfg.Knowledge.Namespace = "KnoteKB"
	}
	return cfg
}
