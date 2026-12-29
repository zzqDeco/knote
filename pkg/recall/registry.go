package recall

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Factory constructs a Plugin from string key-value configuration.
type Factory func(cfg map[string]string) (Plugin, error)

var (
	registryMu sync.RWMutex
	registry   = make(map[string]Factory)
)

// Register registers a named recall plugin factory for compile-time Go plugins.
// It panics if name is empty, factory is nil, or name is already registered.
func Register(name string, factory Factory) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		panic("recall: plugin name must not be empty")
	}
	if factory == nil {
		panic("recall: plugin factory must not be nil")
	}
	registryMu.Lock()
	defer registryMu.Unlock()
	if _, exists := registry[trimmed]; exists {
		panic(fmt.Sprintf("recall: plugin %q is already registered", trimmed))
	}
	registry[trimmed] = factory
}

// Open instantiates a previously registered recall plugin by name.
func Open(name string, cfg map[string]string) (Plugin, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return nil, fmt.Errorf("recall plugin name is required")
	}
	registryMu.RLock()
	factory, ok := registry[trimmed]
	registryMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unknown recall plugin %q (registered: %s)", trimmed, strings.Join(Registered(), ", "))
	}
	copied := make(map[string]string, len(cfg))
	for k, v := range cfg {
		copied[k] = v
	}
	return factory(copied)
}

// Registered returns the deterministically sorted names of all registered plugins.
func Registered() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	names := make([]string, 0, len(registry))
	for name := range registry {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
