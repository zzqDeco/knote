package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/knowledge/authorized/fixture"
	"github.com/zzqDeco/knote/internal/knowledge/primitive"
	"github.com/zzqDeco/knote/internal/protocol"
)

const (
	permissionedFakeEnv              = "KNOTE_FAKE"
	permissionedPrincipalEnv         = "KNOTE_PERMISSIONED_PRINCIPAL"
	permissionedIdentityWatermarkEnv = "KNOTE_PERMISSIONED_IDENTITY_WATERMARK"
	openFGAEndpointEnv               = "KNOTE_OPENFGA_ENDPOINT"
	openFGAStoreIDEnv                = "KNOTE_OPENFGA_STORE_ID"
	openFGAStoreNameEnv              = "KNOTE_OPENFGA_STORE_NAME"
	openFGAModelIDEnv                = "KNOTE_OPENFGA_MODEL_ID"
	openFGATimeoutEnv                = "KNOTE_OPENFGA_TIMEOUT"
	openFGAConsistencyEnv            = "KNOTE_OPENFGA_CONSISTENCY"
	permissionedTelemetryPathEnv     = "KNOTE_PERMISSIONED_TELEMETRY_PATH"
	adminTokenEnv                    = "KNOTE_ADMIN_TOKEN"
	remoteEndpointEnv                = "KNOTE_ENDPOINT"
	remoteTokenEnv                   = "KNOTE_TOKEN"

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
			MaxDepth:            3,
			MaxFrontierWidth:    primitive.MaxPrimitiveItems,
			MaxCandidatesPerHop: primitive.MaxPrimitiveItems,
			MaxTotalResources:   10_000,
			MaxBatchChecks:      512,
			MaxWallClockMillis:  15_000,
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

func loadServeOpenFGABootstrapOptions(defaultStoreName string) (authz.OpenFGABootstrapOptions, error) {
	endpoint, err := requiredPermissionedEnv(openFGAEndpointEnv)
	if err != nil {
		return authz.OpenFGABootstrapOptions{}, err
	}
	apiToken, err := requiredPermissionedEnv(authz.APITokenEnv)
	if err != nil {
		return authz.OpenFGABootstrapOptions{}, err
	}
	storeID := strings.TrimSpace(os.Getenv(openFGAStoreIDEnv))
	modelID := strings.TrimSpace(os.Getenv(openFGAModelIDEnv))
	storeName := strings.TrimSpace(os.Getenv(openFGAStoreNameEnv))
	if storeName == "" {
		storeName = strings.TrimSpace(defaultStoreName)
	}
	timeout := defaultOpenFGATimeout
	if value := strings.TrimSpace(os.Getenv(openFGATimeoutEnv)); value != "" {
		timeout, err = time.ParseDuration(value)
		if err != nil || timeout <= 0 {
			return authz.OpenFGABootstrapOptions{}, fmt.Errorf("%s must be a positive duration", openFGATimeoutEnv)
		}
	}
	consistency := authz.ConsistencyHigherConsistency
	if value := strings.TrimSpace(os.Getenv(openFGAConsistencyEnv)); value != "" {
		switch value {
		case string(authz.ConsistencyHigherConsistency):
		case string(authz.ConsistencyMinimizeLatency):
			consistency = authz.ConsistencyMinimizeLatency
		default:
			return authz.OpenFGABootstrapOptions{}, fmt.Errorf("%s has unsupported value %q", openFGAConsistencyEnv, value)
		}
	}
	return authz.OpenFGABootstrapOptions{
		Endpoint:             endpoint,
		APIToken:             apiToken,
		StoreID:              storeID,
		StoreName:            storeName,
		AuthorizationModelID: modelID,
		Timeout:              timeout,
		Consistency:          consistency,
	}, nil
}
