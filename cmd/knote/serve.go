//go:build !windows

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
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/controlstore"
	"github.com/zzqDeco/knote/internal/gateway"
	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/knowledge/hybrid"
	"github.com/zzqDeco/knote/internal/objectstore"
	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/pkg/recall"
)

const (
	mcpJWTSecretEnv        = "KNOTE_MCP_JWT_SECRET"
	mcpJWKSURLEnv          = "KNOTE_MCP_JWKS_URL"
	mcpJWTIssuerEnv        = "KNOTE_MCP_JWT_ISSUER"
	mcpJWTAudienceEnv      = "KNOTE_MCP_JWT_AUDIENCE"
	adminAuditPathEnv      = "KNOTE_ADMIN_AUDIT_PATH"
	metricsTokenEnv        = "KNOTE_METRICS_TOKEN"
	clusterStatePathEnv    = "KNOTE_CLUSTER_STATE_PATH"
	clusterRedisURLEnv     = "KNOTE_CLUSTER_REDIS_URL"
	clusterKeyPrefixEnv    = "KNOTE_CLUSTER_KEY_PREFIX"
	clusterSyncIntervalEnv = "KNOTE_CLUSTER_SYNC_INTERVAL"

	dataDirEnv        = "KNOTE_DATA_DIR"
	dbURLEnv          = "KNOTE_DB_URL"
	objectStoreEnv    = "KNOTE_OBJECT_STORE"
	tenantIDEnv       = "KNOTE_TENANT_ID"
	kbIDEnv           = "KNOTE_KB_ID"
	kbsEnv            = "KNOTE_KBS"
	orgIDEnv          = "KNOTE_ORG_ID"
	bootstrapAdminEnv = "KNOTE_BOOTSTRAP_ADMIN"
	readOnlyEnv       = "KNOTE_READ_ONLY"
	gcIntervalEnv     = "KNOTE_GC_INTERVAL"
	gcMinAgeEnv       = "KNOTE_GC_MIN_AGE"

	defaultServeRateLimitRPM  = 300
	defaultServeMaxConcurrent = 64
	defaultOutboxRetryPeriod  = 2 * time.Second
	defaultScheduledGCTimeout = 5 * time.Minute
)

type serveOptions struct {
	DataDir          string
	DBURL            string
	ObjectStore      string
	TenantID         string
	KBID             string
	AdditionalKBs    string
	OrgID            string
	OpenFGAStoreName string
	BootstrapAdmin   string
	ReadOnly         bool
	ListenAddr       string
	MCPStdio         bool
	AllowedOrigins   []string
	JWTIssuer        string
	JWTAudience      string
	RateLimitRPM     int
	MaxConcurrent    int
	GCInterval       time.Duration
	GCMinAge         time.Duration
	DisableMetrics   bool
}

type serveRuntime struct {
	HTTPHandler      http.Handler
	MCPHandler       *gateway.MCPHandler
	StdioClaims      gateway.PrincipalClaims
	Backend          string
	EmbeddingModel   string
	RecallPluginDesc string
	ClusterMode      string
	ReadOnly         bool
	coordinator      gateway.StateCoordinator
	kbManager        *kbRuntimeManager
	controlStore     controlstore.Store
	recallCloser     recall.Closer
	outboxCancel     context.CancelFunc
	outboxDone       chan struct{}
	gcCancel         context.CancelFunc
	gcDone           chan struct{}
}

func (r *serveRuntime) Close() error {
	if r == nil {
		return nil
	}
	if r.gcCancel != nil {
		r.gcCancel()
		if r.gcDone != nil {
			<-r.gcDone
		}
	}
	if r.outboxCancel != nil {
		r.outboxCancel()
		if r.outboxDone != nil {
			<-r.outboxDone
		}
	}
	var firstErr error
	if r.kbManager != nil {
		if err := r.kbManager.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if r.controlStore != nil {
		if err := r.controlStore.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if r.coordinator != nil {
		if err := r.coordinator.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if r.recallCloser != nil {
		if err := r.recallCloser.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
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
		if rt.RecallPluginDesc != "" {
			extras = append(extras, "recall_plugin="+rt.RecallPluginDesc)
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

	defaultReadOnly := false
	if rawRO := strings.TrimSpace(os.Getenv(readOnlyEnv)); rawRO != "" {
		parsed, err := strconv.ParseBool(rawRO)
		if err != nil {
			return serveOptions{}, 2, fmt.Errorf("%s must be a boolean (true/false)", readOnlyEnv)
		}
		defaultReadOnly = parsed
	}

	dataDir := fs.String("data-dir", strings.TrimSpace(os.Getenv(dataDirEnv)), "managed local data directory for embedded controlstore and objectstore")
	dbURL := fs.String("db-url", strings.TrimSpace(os.Getenv(dbURLEnv)), "controlstore DSN (postgres://..., file://..., memory://)")
	objectStore := fs.String("object-store", strings.TrimSpace(os.Getenv(objectStoreEnv)), "objectstore DSN (s3://..., file://..., or local directory)")
	tenantID := fs.String("tenant", envOrDefault(tenantIDEnv, "local"), "tenant identifier for managed online storage")
	kbID := fs.String("kb", envOrDefault(kbIDEnv, "KnoteKB"), "knowledge base identifier for managed online storage")
	additionalKBs := fs.String("kbs", strings.TrimSpace(os.Getenv(kbsEnv)), "comma-separated additional knowledge base IDs (optional kb@org syntax)")
	orgID := fs.String("org", envOrDefault(orgIDEnv, "default"), "organization identifier for managed online storage")
	openFGAStoreName := fs.String("openfga-store-name", strings.TrimSpace(os.Getenv(openFGAStoreNameEnv)), "OpenFGA store name used for auto-bootstrap when KNOTE_OPENFGA_STORE_ID is unset")
	bootstrapAdmin := fs.String("bootstrap-admin", strings.TrimSpace(os.Getenv(bootstrapAdminEnv)), "initial organization admin user ID (idempotent)")
	readOnly := fs.Bool("read-only", defaultReadOnly, "disable mutating document CRUD endpoints and MCP write tools")
	listen := fs.String("listen", "127.0.0.1:8090", "HTTP listen address")
	mcpStdio := fs.Bool("mcp-stdio", false, "run MCP JSON-RPC 2.0 over stdin/stdout")
	originsRaw := fs.String("allowed-origins", "", "comma-separated allowlisted Origin headers")
	jwtIssuer := fs.String("jwt-issuer", strings.TrimSpace(os.Getenv(mcpJWTIssuerEnv)), "required JWT iss claim")
	jwtAudience := fs.String("jwt-audience", strings.TrimSpace(os.Getenv(mcpJWTAudienceEnv)), "required JWT aud claim")
	defaultGCInterval := time.Duration(0)
	if rawGCInt := strings.TrimSpace(os.Getenv(gcIntervalEnv)); rawGCInt != "" {
		parsed, err := time.ParseDuration(rawGCInt)
		if err != nil || parsed < 0 {
			return serveOptions{}, 2, fmt.Errorf("%s must be a non-negative Go duration", gcIntervalEnv)
		}
		defaultGCInterval = parsed
	}
	defaultGCMinAge := authorized.DefaultGCMinAge
	if rawGCAge := strings.TrimSpace(os.Getenv(gcMinAgeEnv)); rawGCAge != "" {
		parsed, err := time.ParseDuration(rawGCAge)
		if err != nil || parsed < 0 {
			return serveOptions{}, 2, fmt.Errorf("%s must be a non-negative Go duration", gcMinAgeEnv)
		}
		defaultGCMinAge = parsed
	}

	rateLimitRPM := fs.Int("rate-limit-rpm", defaultServeRateLimitRPM, "per-principal request rate limit per minute (0 disables)")
	maxConcurrent := fs.Int("max-concurrent", defaultServeMaxConcurrent, "maximum concurrent HTTP MCP requests (0 disables)")
	gcInterval := fs.Duration("gc-interval", defaultGCInterval, "optional periodic background orphan blob GC interval (0 disables)")
	gcMinAge := fs.Duration("gc-min-age", defaultGCMinAge, "minimum orphan blob age before scheduled GC sweeps it")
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
	if *gcInterval < 0 {
		return serveOptions{}, 2, fmt.Errorf("--gc-interval must be >= 0")
	}
	if *gcMinAge < 0 {
		return serveOptions{}, 2, fmt.Errorf("--gc-min-age must be >= 0")
	}

	var allowedOrigins []string
	for _, part := range strings.Split(*originsRaw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			allowedOrigins = append(allowedOrigins, trimmed)
		}
	}
	return serveOptions{
		DataDir:          strings.TrimSpace(*dataDir),
		DBURL:            strings.TrimSpace(*dbURL),
		ObjectStore:      strings.TrimSpace(*objectStore),
		TenantID:         strings.TrimSpace(*tenantID),
		KBID:             strings.TrimSpace(*kbID),
		AdditionalKBs:    strings.TrimSpace(*additionalKBs),
		OrgID:            strings.TrimSpace(*orgID),
		OpenFGAStoreName: strings.TrimSpace(*openFGAStoreName),
		BootstrapAdmin:   strings.TrimSpace(*bootstrapAdmin),
		ReadOnly:         *readOnly,
		ListenAddr:       strings.TrimSpace(*listen),
		MCPStdio:         *mcpStdio,
		AllowedOrigins:   allowedOrigins,
		JWTIssuer:        strings.TrimSpace(*jwtIssuer),
		JWTAudience:      strings.TrimSpace(*jwtAudience),
		RateLimitRPM:     *rateLimitRPM,
		MaxConcurrent:    *maxConcurrent,
		GCInterval:       *gcInterval,
		GCMinAge:         *gcMinAge,
		DisableMetrics:   !*enableMetrics,
	}, 0, nil
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func buildServeRuntime(ctx context.Context, opts serveOptions) (*serveRuntime, error) {
	if opts.RateLimitRPM < 0 {
		return nil, fmt.Errorf("rate-limit-rpm must be >= 0")
	}
	if opts.MaxConcurrent < 0 {
		return nil, fmt.Errorf("max-concurrent must be >= 0")
	}
	if opts.GCInterval < 0 {
		return nil, fmt.Errorf("gc-interval must be >= 0")
	}
	if opts.GCMinAge < 0 {
		return nil, fmt.Errorf("gc-min-age must be >= 0")
	}
	backendName := permissionedBackendHybrid

	scope := controlstore.Scope{
		TenantID:        opts.TenantID,
		KnowledgeBaseID: opts.KBID,
		OrganizationID:  opts.OrgID,
	}
	if scope.TenantID == "" {
		scope.TenantID = "local"
	}
	if scope.KnowledgeBaseID == "" {
		scope.KnowledgeBaseID = "KnoteKB"
	}
	if scope.OrganizationID == "" {
		scope.OrganizationID = "default"
	}
	if err := scope.Validate(); err != nil {
		return nil, fmt.Errorf("invalid managed storage scope: %w", err)
	}

	defaultStoreName := opts.OpenFGAStoreName
	if defaultStoreName == "" {
		defaultStoreName = fmt.Sprintf("knote-%s-%s", scope.TenantID, scope.KnowledgeBaseID)
	}
	bootstrapOpts, err := loadServeOpenFGABootstrapOptions(defaultStoreName)
	if err != nil {
		return nil, err
	}
	bootstrapRes, err := authz.BootstrapOpenFGA(ctx, bootstrapOpts)
	if err != nil {
		return nil, fmt.Errorf("bootstrap OpenFGA: %w", err)
	}
	openFGA := bootstrapRes.Config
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
		fallbackJWTAuth  gateway.Authenticator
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
		if adminValue := os.Getenv(adminTokenEnv); adminValue != "" {
			if adminValue != strings.TrimSpace(adminValue) {
				return nil, fmt.Errorf("%s must not contain leading or trailing whitespace", adminTokenEnv)
			}
			adminToken = adminValue
		}
		secret := os.Getenv(mcpJWTSecretEnv)
		jwksURL := strings.TrimSpace(os.Getenv(mcpJWKSURLEnv))
		hasSecret := strings.TrimSpace(secret) != ""
		hasJWKS := jwksURL != ""
		switch {
		case hasSecret && hasJWKS:
			return nil, fmt.Errorf("only one of %s or %s may be configured for HTTP MCP gateway", mcpJWTSecretEnv, mcpJWKSURLEnv)
		case !hasSecret && !hasJWKS && adminToken == "":
			return nil, fmt.Errorf("%s, %s, or %s is required for HTTP MCP gateway", mcpJWTSecretEnv, mcpJWKSURLEnv, adminTokenEnv)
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
			fallbackJWTAuth = jwtAuth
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
			fallbackJWTAuth = jwksAuth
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

	authorizer, err := authz.NewOpenFGA(openFGA)
	if err != nil {
		return nil, fmt.Errorf("initialize OpenFGA authorizer: %w", err)
	}

	embedder, err := loadOptionalEmbedder()
	if err != nil {
		return nil, fmt.Errorf("configure embedder: %w", err)
	}
	var (
		vectorScorer   hybrid.VectorScorer
		docEmbedder    authorized.DocumentEmbedder
		embeddingModel string
	)
	if embedder != nil {
		docEmbedder = embedder
		embScorer, err := hybrid.NewEmbeddingVectorScorer(embedder)
		if err != nil {
			return nil, fmt.Errorf("configure embedding vector scorer: %w", err)
		}
		minScore, err := loadOptionalEmbeddingMinScore()
		if err != nil {
			return nil, err
		}
		if minScore > 0 {
			if err := embScorer.SetMinSimilarity(minScore); err != nil {
				return nil, fmt.Errorf("configure embedding minimum score: %w", err)
			}
		}
		vectorScorer = embScorer
		embeddingModel = embedder.Model()
	}

	recallOpts, recallDesc, err := loadOptionalRecallPlugin(gatewayMetrics, os.Stderr)
	if err != nil {
		return nil, err
	}
	var recallCloser recall.Closer
	if recallOpts != nil && recallOpts.Plugin != nil {
		if c, ok := recallOpts.Plugin.(recall.Closer); ok {
			recallCloser = c
		}
	}
	closeRecallOnErr := true
	defer func() {
		if closeRecallOnErr && recallCloser != nil {
			_ = recallCloser.Close()
		}
	}()

	var (
		ctrlStore    controlstore.Store
		kbMgr        *kbRuntimeManager
		outboxCancel context.CancelFunc
		outboxDone   chan struct{}
		gcCancel     context.CancelFunc
		gcDone       chan struct{}
	)
	closeOnlineOnErr := true
	defer func() {
		if !closeOnlineOnErr {
			return
		}
		if gcCancel != nil {
			gcCancel()
			if gcDone != nil {
				<-gcDone
			}
		}
		if outboxCancel != nil {
			outboxCancel()
			if outboxDone != nil {
				<-outboxDone
			}
		}
		if kbMgr != nil {
			_ = kbMgr.Close()
		}
		if ctrlStore != nil {
			_ = ctrlStore.Close()
		}
	}()

	dbDSN, objDSN, err := resolveOnlineStorageDSNs(opts)
	if err != nil {
		return nil, err
	}

	ctrlStore, err = controlstore.Open(ctx, dbDSN)
	if err != nil {
		return nil, fmt.Errorf("open controlstore: %w", err)
	}
	tokenStore := &controlstoreAccessTokenAdapter{
		store:    ctrlStore,
		tenantID: scope.TenantID,
	}
	if !opts.MCPStdio {
		patAuth, err := gateway.NewPATAuthenticator(tokenStore, protocolConsistency, nil)
		if err != nil {
			return nil, fmt.Errorf("configure managed PAT authenticator: %w", err)
		}
		authBackend, err = gateway.NewCompositeAuthenticator(patAuth, fallbackJWTAuth)
		if err != nil {
			return nil, fmt.Errorf("configure composite HTTP authenticator: %w", err)
		}
	}
	objStore, err := objectstore.Open(objDSN)
	if err != nil {
		return nil, fmt.Errorf("open objectstore: %w", err)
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

	kbMgr = &kbRuntimeManager{
		mounted:        make(map[string]*gateway.KBRuntime),
		ctrlStore:      ctrlStore,
		objStore:       objStore,
		authorizer:     authorizer,
		openFGA:        openFGA,
		storeCreated:   bootstrapRes.StoreCreated,
		vectorScorer:   vectorScorer,
		docEmbedder:    docEmbedder,
		recallOpts:     recallOpts,
		telemetrySink:  telemetrySink,
		backendName:    backendName,
		tenantID:       scope.TenantID,
		defaultKBID:    scope.KnowledgeBaseID,
		defaultOrgID:   scope.OrganizationID,
		bootstrapAdmin: opts.BootstrapAdmin,
		readOnly:       opts.ReadOnly,
		rateLimitRPM:   opts.RateLimitRPM,
		defaultCoord:   coordinator,
	}

	defaultRT, err := kbMgr.mountKB(ctx, scope, true)
	if err != nil {
		return nil, err
	}
	extraSpecs, err := parseAdditionalKBSpecs(opts.AdditionalKBs, scope.OrganizationID)
	if err != nil {
		return nil, err
	}
	for _, spec := range extraSpecs {
		if _, err := kbMgr.mountKB(ctx, controlstore.Scope{
			TenantID:        scope.TenantID,
			KnowledgeBaseID: spec.KBID,
			OrganizationID:  spec.OrgID,
		}, spec.KBID == scope.KnowledgeBaseID); err != nil {
			return nil, err
		}
	}
	if !opts.ReadOnly {
		if existingKBs, err := ctrlStore.ListKnowledgeBases(ctx, scope.TenantID); err == nil {
			for _, sc := range existingKBs {
				kbMgr.mu.RLock()
				_, alreadyMounted := kbMgr.mounted[sc.KnowledgeBaseID]
				kbMgr.mu.RUnlock()
				if alreadyMounted {
					continue
				}
				needReconcile := bootstrapRes.StoreCreated
				if !needReconcile {
					needReconcile, err = controlstore.NeedsOpenFGAReconcile(ctx, sc, openFGA.StoreID, authorizer)
					if err != nil {
						return nil, fmt.Errorf("probe OpenFGA tuple state for %s: %w", sc.KnowledgeBaseID, err)
					}
				}
				if needReconcile {
					if _, err := controlstore.ReconcileOpenFGA(
						ctx, ctrlStore, sc, openFGA.StoreID, openFGA.AuthorizationModelID, authorizer, authorizer, false,
					); err != nil {
						return nil, fmt.Errorf("reconcile authoritative OpenFGA tuples for %s: %w", sc.KnowledgeBaseID, err)
					}
				}
			}
		}
	}

	if !opts.ReadOnly {
		outboxCtx, cancel := context.WithCancel(context.Background())
		outboxCancel = cancel
		outboxDone = make(chan struct{})
		go runOutboxRetryLoop(outboxCtx, outboxDone, ctrlStore, openFGA.StoreID, openFGA.AuthorizationModelID, authorizer, gatewayMetrics)
	}

	mcpHandler, err := gateway.NewMCPHandler(defaultRT.Service, defaultRT.Scope, version)
	if err != nil {
		return nil, err
	}
	if gatewayMetrics != nil {
		mcpHandler.SetMetrics(gatewayMetrics)
	}
	mcpHandler.SetErrorLog(os.Stderr)
	mcpHandler.SetDocumentManager(defaultRT.Documents, opts.ReadOnly)
	mcpHandler.SetPermissionManager(defaultRT.Permissions, opts.ReadOnly)
	mcpHandler.SetKBResolver(kbMgr)

	blobGC, err := authorized.NewBlobGarbageCollector(ctrlStore, objStore, opts.ReadOnly)
	if err != nil {
		return nil, fmt.Errorf("initialize blob garbage collector: %w", err)
	}
	if opts.GCInterval > 0 && !opts.ReadOnly {
		gcCtx, cancelGC := context.WithCancel(context.Background())
		gcCancel = cancelGC
		gcDone = make(chan struct{})
		go runScheduledGCLoop(gcCtx, gcDone, opts.GCInterval, opts.GCMinAge, blobGC, gatewayMetrics)
	}
	outboxStatsFn := func(statsCtx context.Context) (gateway.OutboxMetricsSnapshot, error) {
		st, err := ctrlStore.OutboxStats(statsCtx)
		if err != nil {
			return gateway.OutboxMetricsSnapshot{}, err
		}
		var oldestAge float64
		if !st.OldestAt.IsZero() {
			oldestAge = time.Since(st.OldestAt).Seconds()
			if oldestAge < 0 {
				oldestAge = 0
			}
		}
		return gateway.OutboxMetricsSnapshot{
			PendingCount:     st.PendingCount,
			OldestAgeSeconds: oldestAge,
		}, nil
	}
	httpHandler, err := gateway.NewHTTPHandler(gateway.ServerConfig{
		Service:               defaultRT.Service,
		Scope:                 defaultRT.Scope,
		Documents:             defaultRT.Documents,
		Permissions:           defaultRT.Permissions,
		Reconciler:            defaultRT.Reconciler,
		KBResolver:            kbMgr,
		TokenStore:            tokenStore,
		BlobGC:                blobGC,
		OutboxStatsFunc:       outboxStatsFn,
		ReadOnly:              opts.ReadOnly,
		Authenticator:         authBackend,
		AdminToken:            adminToken,
		AllowedOrigins:        opts.AllowedOrigins,
		ServerVersion:         version,
		RateLimitPerMinute:    opts.RateLimitRPM,
		DistributedLimiter:    distributedLimiter,
		MaxConcurrentRequests: opts.MaxConcurrent,
		AdminAuditWriter:      adminAuditWriter,
		ErrorLog:              os.Stderr,
		Metrics:               gatewayMetrics,
		DisableMetrics:        opts.DisableMetrics,
		MetricsToken:          metricsToken,
	})
	if err != nil {
		return nil, err
	}

	closeRecallOnErr = false
	closeCoordinatorOnErr = false
	closeOnlineOnErr = false
	return &serveRuntime{
		HTTPHandler:      httpHandler,
		MCPHandler:       mcpHandler,
		StdioClaims:      stdioClaims,
		Backend:          backendName,
		EmbeddingModel:   embeddingModel,
		RecallPluginDesc: recallDesc,
		ClusterMode:      clusterMode,
		ReadOnly:         opts.ReadOnly,
		coordinator:      coordinator,
		kbManager:        kbMgr,
		controlStore:     ctrlStore,
		recallCloser:     recallCloser,
		outboxCancel:     outboxCancel,
		outboxDone:       outboxDone,
		gcCancel:         gcCancel,
		gcDone:           gcDone,
	}, nil
}

func resolveOnlineStorageDSNs(opts serveOptions) (dbDSN, objDSN string, err error) {
	var absDataDir string
	if opts.DataDir != "" {
		absDataDir, err = filepath.Abs(opts.DataDir)
		if err != nil {
			return "", "", fmt.Errorf("resolve --data-dir: %w", err)
		}
		if err := os.MkdirAll(absDataDir, 0o755); err != nil {
			return "", "", fmt.Errorf("create --data-dir: %w", err)
		}
	}
	dbDSN = opts.DBURL
	if dbDSN == "" && absDataDir != "" {
		dbDSN = filepath.Join(absDataDir, "control.json")
	}
	objDSN = opts.ObjectStore
	if objDSN == "" && absDataDir != "" {
		objDSN = filepath.Join(absDataDir, "objects")
	}
	if dbDSN == "" && objDSN == "" {
		return "", "", fmt.Errorf("--data-dir (or --db-url and --object-store) is required")
	}
	if dbDSN == "" {
		return "", "", fmt.Errorf("--db-url or --data-dir is required in managed storage mode")
	}
	if objDSN == "" {
		return "", "", fmt.Errorf("--object-store or --data-dir is required in managed storage mode")
	}
	return dbDSN, objDSN, nil
}

func applyBootstrapAdminGrant(
	ctx context.Context,
	store controlstore.Store,
	scope controlstore.Scope,
	rawAdmin string,
) error {
	userID := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rawAdmin), authz.TypeUser+":"))
	if err := authz.ValidateConcreteUserID(userID); err != nil {
		return fmt.Errorf("invalid --bootstrap-admin %q: %w", rawAdmin, err)
	}
	subject := authz.TypeUser + ":" + userID
	orgObj := authz.TypeOrganization + ":" + scope.OrganizationID

	existing, err := store.ListACLGrants(ctx, scope.TenantID, scope.KnowledgeBaseID, orgObj)
	if err != nil {
		return err
	}
	hasAdmin := false
	hasMember := false
	for _, g := range existing {
		if g.ObjectRef == orgObj && g.SubjectRef == subject {
			if g.Relation == authz.RelationAdmin {
				hasAdmin = true
			}
			if g.Relation == authz.RelationMember {
				hasMember = true
			}
		}
	}
	if hasAdmin && hasMember {
		return nil
	}
	writes := make([]controlstore.ACLGrant, 0, 2)
	if !hasAdmin {
		writes = append(writes, controlstore.ACLGrant{
			ObjectRef:  orgObj,
			Relation:   authz.RelationAdmin,
			SubjectRef: subject,
		})
	}
	if !hasMember {
		writes = append(writes, controlstore.ACLGrant{
			ObjectRef:  orgObj,
			Relation:   authz.RelationMember,
			SubjectRef: subject,
		})
	}
	_, _, err = store.ApplyACLMutation(ctx, controlstore.ACLMutationRequest{
		Scope:                scope,
		Writes:               writes,
		Actor:                "bootstrap",
		PreventEmptyOrgAdmin: true,
	})
	return err
}

func drainControlstoreOutbox(
	ctx context.Context,
	store controlstore.Store,
	storeID, modelID string,
	writer authz.TupleWriter,
) error {
	const batchLimit = 128
	for round := 0; round < 64; round++ {
		n, err := controlstore.DrainFGAOutbox(ctx, store, storeID, modelID, writer, batchLimit)
		if err != nil {
			return err
		}
		if n < batchLimit {
			return nil
		}
	}
	return fmt.Errorf("initial OpenFGA outbox did not drain within 64 batches")
}

func runOutboxRetryLoop(
	ctx context.Context,
	done chan<- struct{},
	store controlstore.Store,
	storeID, modelID string,
	writer authz.TupleWriter,
	metrics *gateway.Metrics,
) {
	defer close(done)
	ticker := time.NewTicker(defaultOutboxRetryPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			drainCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			_, err := controlstore.DrainFGAOutbox(drainCtx, store, storeID, modelID, writer, 128)
			metrics.RecordOutboxDrain(err == nil)
			if st, statsErr := store.OutboxStats(drainCtx); statsErr == nil {
				var age time.Duration
				if !st.OldestAt.IsZero() {
					age = time.Since(st.OldestAt)
				}
				metrics.SetOutboxBacklog(st.PendingCount, age)
			}
			cancel()
		}
	}
}

func runScheduledGCLoop(
	ctx context.Context,
	done chan<- struct{},
	interval time.Duration,
	minAge time.Duration,
	gc *authorized.BlobGarbageCollector,
	metrics *gateway.Metrics,
) {
	defer close(done)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runCtx, cancel := context.WithTimeout(ctx, defaultScheduledGCTimeout)
			res, err := gc.Collect(runCtx, authorized.BlobGCOptions{
				DryRun: false,
				MinAge: minAge,
			})
			cancel()
			if err != nil {
				metrics.RecordBlobGC("scheduled", "error", 0, 0)
			} else {
				metrics.RecordBlobGC("scheduled", "ok", res.DeletedBlobs, res.ReclaimedBytes)
			}
		}
	}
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

type controlstoreAccessTokenAdapter struct {
	store    controlstore.Store
	tenantID string
}

func (a *controlstoreAccessTokenAdapter) CreateAccessToken(ctx context.Context, req gateway.CreateStoredAccessToken) (gateway.StoredAccessToken, error) {
	rec, err := a.store.CreateAccessToken(ctx, controlstore.CreateAccessTokenRequest{
		TenantID:    a.tenantID,
		TokenID:     req.TokenID,
		Name:        req.Name,
		PrincipalID: req.PrincipalID,
		SecretHash:  req.SecretHash,
		ReadOnly:    req.ReadOnly,
		AllowedKBs:  req.AllowedKBs,
		AgentID:     req.AgentID,
		CreatedBy:   req.CreatedBy,
		ExpiresAt:   req.ExpiresAt,
	})
	if err != nil {
		return gateway.StoredAccessToken{}, mapControlstoreTokenError(err)
	}
	return toGatewayStoredAccessToken(rec), nil
}

func (a *controlstoreAccessTokenAdapter) GetAccessToken(ctx context.Context, tokenID string) (gateway.StoredAccessToken, error) {
	rec, err := a.store.GetAccessToken(ctx, a.tenantID, tokenID)
	if err != nil {
		return gateway.StoredAccessToken{}, mapControlstoreTokenError(err)
	}
	return toGatewayStoredAccessToken(rec), nil
}

func (a *controlstoreAccessTokenAdapter) ListAccessTokens(ctx context.Context, principalID string) ([]gateway.StoredAccessToken, error) {
	recs, err := a.store.ListAccessTokens(ctx, a.tenantID, principalID)
	if err != nil {
		return nil, mapControlstoreTokenError(err)
	}
	out := make([]gateway.StoredAccessToken, len(recs))
	for i, rec := range recs {
		out[i] = toGatewayStoredAccessToken(rec)
	}
	return out, nil
}

func (a *controlstoreAccessTokenAdapter) RevokeAccessToken(ctx context.Context, tokenID, actor string) (gateway.StoredAccessToken, error) {
	rec, err := a.store.RevokeAccessToken(ctx, a.tenantID, tokenID, actor)
	if err != nil {
		return gateway.StoredAccessToken{}, mapControlstoreTokenError(err)
	}
	return toGatewayStoredAccessToken(rec), nil
}

func toGatewayStoredAccessToken(rec controlstore.AccessTokenRecord) gateway.StoredAccessToken {
	return gateway.StoredAccessToken{
		TokenID:     rec.TokenID,
		Name:        rec.Name,
		PrincipalID: rec.PrincipalID,
		SecretHash:  rec.SecretHash,
		ReadOnly:    rec.ReadOnly,
		AllowedKBs:  rec.AllowedKBs,
		AgentID:     rec.AgentID,
		CreatedBy:   rec.CreatedBy,
		CreatedAt:   rec.CreatedAt,
		ExpiresAt:   rec.ExpiresAt,
		RevokedAt:   rec.RevokedAt,
		RevokedBy:   rec.RevokedBy,
	}
}

func mapControlstoreTokenError(err error) error {
	switch {
	case errors.Is(err, controlstore.ErrNotFound):
		return gateway.ErrAccessTokenNotFound
	case errors.Is(err, controlstore.ErrConflict):
		return gateway.ErrAccessTokenConflict
	case errors.Is(err, controlstore.ErrInvalidInput):
		return gateway.ErrAccessTokenInvalidInput
	default:
		return err
	}
}
