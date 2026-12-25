package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/gateway"
	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/knowledge/hybrid"
	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/internal/repository/local"
)

const (
	mcpJWTSecretEnv   = "KNOTE_MCP_JWT_SECRET"
	mcpJWKSURLEnv     = "KNOTE_MCP_JWKS_URL"
	mcpJWTIssuerEnv   = "KNOTE_MCP_JWT_ISSUER"
	mcpJWTAudienceEnv = "KNOTE_MCP_JWT_AUDIENCE"
	adminTokenEnv          = "KNOTE_ADMIN_TOKEN"
	adminAuditPathEnv      = "KNOTE_ADMIN_AUDIT_PATH"
	metricsTokenEnv        = "KNOTE_METRICS_TOKEN"
	clusterStatePathEnv    = "KNOTE_CLUSTER_STATE_PATH"
	clusterRedisURLEnv     = "KNOTE_CLUSTER_REDIS_URL"
	clusterKeyPrefixEnv    = "KNOTE_CLUSTER_KEY_PREFIX"
	clusterSyncIntervalEnv = "KNOTE_CLUSTER_SYNC_INTERVAL"

	defaultServeRateLimitRPM  = 300
	defaultServeMaxConcurrent = 64
)

type serveOptions struct {
	Workspace      string
	ListenAddr     string
	MCPStdio       bool
	AllowedOrigins []string
	JWTIssuer      string
	JWTAudience    string
	RateLimitRPM   int
	MaxConcurrent  int
	DisableMetrics bool
}

type serveRuntime struct {
	HTTPHandler    http.Handler
	MCPHandler     *gateway.MCPHandler
	StdioClaims    gateway.PrincipalClaims
	Backend        string
	EmbeddingModel string
	ClusterMode    string
	coordinator    gateway.StateCoordinator
}

func (r *serveRuntime) Close() error {
	if r == nil || r.coordinator == nil {
		return nil
	}
	return r.coordinator.Close()
}

func runServeCommand(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	opts, code, err := parseServeFlags(args, stderr)
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(stderr, err)
		}
		return code
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	rt, err := buildServeRuntime(ctx, opts)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer func() { _ = rt.Close() }()

	if opts.MCPStdio {
		if err := rt.MCPHandler.ServeStdio(ctx, stdin, stdout, rt.StdioClaims); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}

	srv := gateway.NewHTTPServer(opts.ListenAddr, rt.HTTPHandler)
	errCh := make(chan error, 1)
	go func() {
		var extras []string
		if rt.EmbeddingModel != "" {
			extras = append(extras, "vector_model="+rt.EmbeddingModel)
		}
		if rt.ClusterMode != "" {
			extras = append(extras, "cluster="+rt.ClusterMode)
		}
		if len(extras) > 0 {
			fmt.Fprintf(stderr, "knote mcp gateway listening on %s (backend=%s, %s)\n", opts.ListenAddr, rt.Backend, strings.Join(extras, ", "))
		} else {
			fmt.Fprintf(stderr, "knote mcp gateway listening on %s (backend=%s)\n", opts.ListenAddr, rt.Backend)
		}
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
}

func parseServeFlags(args []string, stderr io.Writer) (serveOptions, int, error) {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)

	workspace := fs.String("workspace", ".", "workspace path")
	listen := fs.String("listen", "127.0.0.1:8090", "HTTP listen address")
	mcpStdio := fs.Bool("mcp-stdio", false, "run MCP JSON-RPC 2.0 over stdin/stdout")
	originsRaw := fs.String("allowed-origins", "", "comma-separated allowlisted Origin headers")
	jwtIssuer := fs.String("jwt-issuer", strings.TrimSpace(os.Getenv(mcpJWTIssuerEnv)), "required JWT iss claim")
	jwtAudience := fs.String("jwt-audience", strings.TrimSpace(os.Getenv(mcpJWTAudienceEnv)), "required JWT aud claim")
	rateLimitRPM := fs.Int("rate-limit-rpm", defaultServeRateLimitRPM, "per-principal request rate limit per minute (0 disables)")
	maxConcurrent := fs.Int("max-concurrent", defaultServeMaxConcurrent, "maximum concurrent HTTP MCP requests (0 disables)")
	enableMetrics := fs.Bool("enable-metrics", true, "expose content-free Prometheus metrics at GET /metrics")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return serveOptions{}, 0, err
		}
		return serveOptions{}, 2, err
	}
	if *rateLimitRPM < 0 {
		return serveOptions{}, 2, fmt.Errorf("--rate-limit-rpm must be >= 0")
	}
	if *maxConcurrent < 0 {
		return serveOptions{}, 2, fmt.Errorf("--max-concurrent must be >= 0")
	}

	var allowedOrigins []string
	for _, part := range strings.Split(*originsRaw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			allowedOrigins = append(allowedOrigins, trimmed)
		}
	}
	return serveOptions{
		Workspace:      *workspace,
		ListenAddr:     strings.TrimSpace(*listen),
		MCPStdio:       *mcpStdio,
		AllowedOrigins: allowedOrigins,
		JWTIssuer:      strings.TrimSpace(*jwtIssuer),
		JWTAudience:    strings.TrimSpace(*jwtAudience),
		RateLimitRPM:   *rateLimitRPM,
		MaxConcurrent:  *maxConcurrent,
		DisableMetrics: !*enableMetrics,
	}, 0, nil
}

func buildServeRuntime(ctx context.Context, opts serveOptions) (*serveRuntime, error) {
	if opts.RateLimitRPM < 0 {
		return nil, fmt.Errorf("rate-limit-rpm must be >= 0")
	}
	if opts.MaxConcurrent < 0 {
		return nil, fmt.Errorf("max-concurrent must be >= 0")
	}
	workspace, err := filepath.Abs(opts.Workspace)
	if err != nil {
		return nil, fmt.Errorf("resolve workspace path: %w", err)
	}
	backendName := permissionedBackendHybrid

	openFGA, err := loadServeOpenFGAConfig()
	if err != nil {
		return nil, err
	}
	protocolConsistency := protocol.ConsistencyHigherConsistency
	if openFGA.Consistency == authz.ConsistencyMinimizeLatency {
		protocolConsistency = protocol.ConsistencyMinimizeLatency
	}

	telemetryPath, err := optionalPermissionedTelemetryPath()
	if err != nil {
		return nil, err
	}
	fileTelemetrySink := newPermissionedTelemetrySink(telemetryPath)
	var gatewayMetrics *gateway.Metrics
	if !opts.DisableMetrics {
		gatewayMetrics = gateway.NewMetrics()
	}
	telemetrySink := fileTelemetrySink
	if gatewayMetrics != nil {
		telemetrySink = combineTelemetrySinks(fileTelemetrySink, gatewayMetrics.TelemetrySink())
	}

	var (
		authBackend      gateway.Authenticator
		stdioClaims      gateway.PrincipalClaims
		adminToken       string
		metricsToken     string
		adminAuditWriter io.Writer
	)
	if opts.MCPStdio {
		principal, err := requiredPermissionedEnv(permissionedPrincipalEnv)
		if err != nil {
			return nil, err
		}
		watermark, err := requiredPermissionedEnv(permissionedIdentityWatermarkEnv)
		if err != nil {
			return nil, err
		}
		staticAuth, err := gateway.NewStaticPrincipalAuthenticator(gateway.PrincipalClaims{
			PrincipalID:       principal,
			IdentityWatermark: watermark,
			SessionID:         "mcp_stdio",
			Consistency:       protocolConsistency,
		})
		if err != nil {
			return nil, fmt.Errorf("stdio principal configuration: %w", err)
		}
		authBackend = staticAuth
		stdioClaims = staticAuth.Claims()
	} else {
		secret := os.Getenv(mcpJWTSecretEnv)
		jwksURL := strings.TrimSpace(os.Getenv(mcpJWKSURLEnv))
		hasSecret := strings.TrimSpace(secret) != ""
		hasJWKS := jwksURL != ""
		switch {
		case hasSecret && hasJWKS:
			return nil, fmt.Errorf("only one of %s or %s may be configured for HTTP MCP gateway", mcpJWTSecretEnv, mcpJWKSURLEnv)
		case !hasSecret && !hasJWKS:
			return nil, fmt.Errorf("%s or %s is required for HTTP MCP gateway", mcpJWTSecretEnv, mcpJWKSURLEnv)
		case hasSecret:
			jwtAuth, err := gateway.NewHS256JWTAuthenticator(gateway.HS256Config{
				Secret:             []byte(secret),
				Issuer:             opts.JWTIssuer,
				Audience:           opts.JWTAudience,
				DefaultConsistency: protocolConsistency,
			})
			if err != nil {
				return nil, fmt.Errorf("configure MCP JWT authenticator: %w", err)
			}
			authBackend = jwtAuth
		case hasJWKS:
			jwksAuth, err := gateway.NewJWKSJWTAuthenticator(gateway.JWKSConfig{
				JWKSURL:            jwksURL,
				Issuer:             opts.JWTIssuer,
				Audience:           opts.JWTAudience,
				DefaultConsistency: protocolConsistency,
			})
			if err != nil {
				return nil, fmt.Errorf("configure MCP JWKS authenticator: %w", err)
			}
			authBackend = jwksAuth
		}
		if adminValue := os.Getenv(adminTokenEnv); adminValue != "" {
			if adminValue != strings.TrimSpace(adminValue) {
				return nil, fmt.Errorf("%s must not contain leading or trailing whitespace", adminTokenEnv)
			}
			adminToken = adminValue
		}
		if metricsValue := os.Getenv(metricsTokenEnv); metricsValue != "" {
			if metricsValue != strings.TrimSpace(metricsValue) {
				return nil, fmt.Errorf("%s must not contain leading or trailing whitespace", metricsTokenEnv)
			}
			metricsToken = metricsValue
		}
		if auditPath := strings.TrimSpace(os.Getenv(adminAuditPathEnv)); auditPath != "" {
			if !filepath.IsAbs(auditPath) {
				return nil, fmt.Errorf("%s must be an absolute path", adminAuditPathEnv)
			}
			adminAuditWriter = adminAuditFileWriter{path: auditPath}
		}
	}

	repo := local.New(workspace)
	loader, err := authorized.NewBundleEvidenceLoader(repo)
	if err != nil {
		return nil, err
	}
	cache, err := authorized.NewQueryCache(permissionedQueryCacheSize)
	if err != nil {
		return nil, err
	}
	authorizer, err := authz.NewOpenFGA(openFGA)
	if err != nil {
		return nil, fmt.Errorf("initialize OpenFGA authorizer: %w", err)
	}

	vectorScorer, embeddingModel, err := loadOptionalVectorScorer()
	if err != nil {
		return nil, fmt.Errorf("configure embedding vector scorer: %w", err)
	}
	primitiveBackend, err := hybrid.New(hybrid.Options{
		Reader:       repo,
		VectorScorer: vectorScorer,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize hybrid engine: %w", err)
	}

	service, err := authorized.New(authorized.Options{
		Backend:          primitiveBackend,
		Authorizer:       authorizer,
		Loader:           loader,
		Cache:            cache,
		RetrieverVersion: permissionedRetrieverVersion,
		PromptVersion:    permissionedPromptVersion,
		RetrieveLimit:    20,
		EvidenceLimit:    8,
		Traversal:        productionTraversalConfig(),
		Telemetry:        telemetrySink,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize authorized service: %w", err)
	}

	coordinator, distributedLimiter, clusterMode, err := loadOptionalClusterCoordinator(openFGA, opts.RateLimitRPM)
	if err != nil {
		return nil, err
	}
	closeCoordinatorOnErr := true
	defer func() {
		if closeCoordinatorOnErr && coordinator != nil {
			_ = coordinator.Close()
		}
	}()

	scopeMgr, err := gateway.NewScopeManager(ctx, gateway.ScopeManagerOptions{
		StoreID:              openFGA.StoreID,
		AuthorizationModelID: openFGA.AuthorizationModelID,
		BackendName:          backendName,
		Cache:                cache,
		ScopeProvider:        loader,
		Coordinator:          coordinator,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize gateway scope manager: %w", err)
	}

	mcpHandler, err := gateway.NewMCPHandler(service, scopeMgr, version)
	if err != nil {
		return nil, err
	}
	if gatewayMetrics != nil {
		mcpHandler.SetMetrics(gatewayMetrics)
	}
	httpHandler, err := gateway.NewHTTPHandler(gateway.ServerConfig{
		Service:               service,
		Scope:                 scopeMgr,
		Authenticator:         authBackend,
		AdminToken:            adminToken,
		AllowedOrigins:        opts.AllowedOrigins,
		ServerVersion:         version,
		RateLimitPerMinute:    opts.RateLimitRPM,
		DistributedLimiter:    distributedLimiter,
		MaxConcurrentRequests: opts.MaxConcurrent,
		AdminAuditWriter:      adminAuditWriter,
		Metrics:               gatewayMetrics,
		DisableMetrics:        opts.DisableMetrics,
		MetricsToken:          metricsToken,
	})
	if err != nil {
		return nil, err
	}

	closeCoordinatorOnErr = false
	return &serveRuntime{
		HTTPHandler:    httpHandler,
		MCPHandler:     mcpHandler,
		StdioClaims:    stdioClaims,
		Backend:        backendName,
		EmbeddingModel: embeddingModel,
		ClusterMode:    clusterMode,
		coordinator:    coordinator,
	}, nil
}

func loadOptionalClusterCoordinator(
	openFGA authz.OpenFGAConfig,
	rateLimitRPM int,
) (gateway.StateCoordinator, gateway.DistributedRateLimiter, string, error) {
	statePath := os.Getenv(clusterStatePathEnv)
	redisURL := strings.TrimSpace(os.Getenv(clusterRedisURLEnv))
	hasFile := strings.TrimSpace(statePath) != ""
	hasRedis := redisURL != ""
	if hasFile && hasRedis {
		return nil, nil, "", fmt.Errorf("only one of %s or %s may be configured", clusterStatePathEnv, clusterRedisURLEnv)
	}
	if !hasFile && !hasRedis {
		return nil, nil, "", nil
	}

	syncInterval := gateway.DefaultClusterSyncInterval
	useExplicit := false
	if rawInterval := strings.TrimSpace(os.Getenv(clusterSyncIntervalEnv)); rawInterval != "" {
		parsed, err := time.ParseDuration(rawInterval)
		if err != nil || parsed < 0 {
			return nil, nil, "", fmt.Errorf("%s must be a non-negative Go duration", clusterSyncIntervalEnv)
		}
		syncInterval = parsed
		useExplicit = true
	}

	if hasFile {
		coord, err := gateway.NewFileStateCoordinator(gateway.FileCoordinatorConfig{
			Path:                 statePath,
			StoreID:              openFGA.StoreID,
			AuthorizationModelID: openFGA.AuthorizationModelID,
			SyncInterval:         syncInterval,
			UseExplicitInterval:  useExplicit,
		})
		if err != nil {
			return nil, nil, "", fmt.Errorf("configure file cluster coordinator: %w", err)
		}
		return coord, nil, "file", nil
	}

	coord, err := gateway.NewRedisStateCoordinator(gateway.RedisCoordinatorConfig{
		URL:                  redisURL,
		StoreID:              openFGA.StoreID,
		AuthorizationModelID: openFGA.AuthorizationModelID,
		KeyPrefix:            strings.TrimSpace(os.Getenv(clusterKeyPrefixEnv)),
		SyncInterval:         syncInterval,
		UseExplicitInterval:  useExplicit,
	})
	if err != nil {
		return nil, nil, "", fmt.Errorf("configure redis cluster coordinator: %w", err)
	}
	var limiter gateway.DistributedRateLimiter
	if rateLimitRPM > 0 {
		limiter, err = coord.RateLimiter(rateLimitRPM)
		if err != nil {
			_ = coord.Close()
			return nil, nil, "", fmt.Errorf("configure redis distributed rate limiter: %w", err)
		}
	}
	return coord, limiter, "redis", nil
}

type adminAuditFileWriter struct {
	path string
}

func (w adminAuditFileWriter) Write(p []byte) (int, error) {
	if err := appendPermissionedTelemetryRecord(w.path, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func loadServeOpenFGAConfig() (authz.OpenFGAConfig, error) {
	endpoint, err := requiredPermissionedEnv(openFGAEndpointEnv)
	if err != nil {
		return authz.OpenFGAConfig{}, err
	}
	storeID, err := requiredPermissionedEnv(openFGAStoreIDEnv)
	if err != nil {
		return authz.OpenFGAConfig{}, err
	}
	modelID, err := requiredPermissionedEnv(openFGAModelIDEnv)
	if err != nil {
		return authz.OpenFGAConfig{}, err
	}
	if _, err := requiredPermissionedEnv(authz.APITokenEnv); err != nil {
		return authz.OpenFGAConfig{}, err
	}
	timeout := defaultOpenFGATimeout
	if value := strings.TrimSpace(os.Getenv(openFGATimeoutEnv)); value != "" {
		timeout, err = time.ParseDuration(value)
		if err != nil || timeout <= 0 {
			return authz.OpenFGAConfig{}, fmt.Errorf("%s must be a positive duration", openFGATimeoutEnv)
		}
	}
	consistency := authz.ConsistencyHigherConsistency
	if value := strings.TrimSpace(os.Getenv(openFGAConsistencyEnv)); value != "" {
		switch value {
		case string(authz.ConsistencyHigherConsistency):
		case string(authz.ConsistencyMinimizeLatency):
			consistency = authz.ConsistencyMinimizeLatency
		default:
			return authz.OpenFGAConfig{}, fmt.Errorf("%s has unsupported value %q", openFGAConsistencyEnv, value)
		}
	}
	return authz.OpenFGAConfig{
		Endpoint:             endpoint,
		StoreID:              storeID,
		AuthorizationModelID: modelID,
		Timeout:              timeout,
		Consistency:          consistency,
	}, nil
}
