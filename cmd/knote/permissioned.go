package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/knowledge/authorized/fixture"
	"github.com/zzqDeco/knote/internal/protocol"
)

const (
	permissionedFakeEnv              = "KNOTE_FAKE"
	permissionedPrincipalEnv         = "KNOTE_PERMISSIONED_PRINCIPAL"
	permissionedIdentityWatermarkEnv = "KNOTE_PERMISSIONED_IDENTITY_WATERMARK"
	openFGAEndpointEnv               = "KNOTE_OPENFGA_ENDPOINT"
	openFGAStoreIDEnv                = "KNOTE_OPENFGA_STORE_ID"
	openFGAModelIDEnv                = "KNOTE_OPENFGA_MODEL_ID"
	openFGATimeoutEnv                = "KNOTE_OPENFGA_TIMEOUT"
	openFGAConsistencyEnv            = "KNOTE_OPENFGA_CONSISTENCY"
	permissionedTelemetryPathEnv     = "KNOTE_PERMISSIONED_TELEMETRY_PATH"

	permissionedBackendHybrid    = "hybrid"
	permissionedQueryCacheSize   = 64
	permissionedRetrieverVersion = "permissioned-retriever-v1"
	defaultOpenFGATimeout        = 3 * time.Second
)

var permissionedRequestSequence atomic.Uint64

func optionalPermissionedTelemetryPath() (string, error) {
	path := strings.TrimSpace(os.Getenv(permissionedTelemetryPathEnv))
	if path != "" && !filepath.IsAbs(path) {
		return "", fmt.Errorf("%s must be an absolute path", permissionedTelemetryPathEnv)
	}
	return path, nil
}

func requiredPermissionedEnv(name string) (string, error) {
	value, ok := os.LookupEnv(name)
	if !ok || value == "" || value != strings.TrimSpace(value) {
		return "", fmt.Errorf("%s must contain a non-empty value", name)
	}
	return value, nil
}

func productionTraversalConfig() authorized.TraversalConfig {
	return authorized.TraversalConfig{
		Enabled:               true,
		BatchCheckConcurrency: 4,
		PredicateSources: []protocol.ClaimPredicateSourceKey{
			protocol.ClaimPredicateDependsOn,
			protocol.ClaimPredicateDerivedFrom,
			protocol.ClaimPredicatePartOf,
			protocol.ClaimPredicateRelatedTo,
			protocol.ClaimPredicateSupports,
		},
		ResourceKinds: []protocol.GraphResourceKind{
			protocol.GraphResourceClaim,
			protocol.GraphResourceEntity,
		},
		Direction: protocol.TraversalOutbound,
		Limits: protocol.TraversalLimits{
			MaxDepth: 3, MaxFrontierWidth: 32, MaxCandidatesPerHop: 32,
			MaxTotalResources: 10_000, MaxBatchChecks: 512, MaxWallClockMillis: 15_000,
		},
	}
}

func permissionedFixturePrincipal() (string, error) {
	principal := strings.TrimSpace(os.Getenv(permissionedPrincipalEnv))
	if principal == "" {
		return fixture.Alice, nil
	}
	switch principal {
	case fixture.Alice, fixture.Bob:
		return principal, nil
	default:
		return "", fmt.Errorf("%s must be %q or %q in fake mode", permissionedPrincipalEnv, fixture.Alice, fixture.Bob)
	}
}
