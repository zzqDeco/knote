package authz

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	openfga "github.com/openfga/go-sdk"
	fgaclient "github.com/openfga/go-sdk/client"
	"github.com/openfga/go-sdk/credentials"

	"github.com/zzqDeco/knote/internal/authz/model"
)

// OpenFGABootstrapOptions configures idempotent OpenFGA store and authorization
// model discovery/creation. When both StoreID and AuthorizationModelID are
// provided, BootstrapOpenFGA returns immediately without remote admin calls.
type OpenFGABootstrapOptions struct {
	Endpoint             string
	APIToken             string
	StoreID              string
	StoreName            string
	AuthorizationModelID string
	ModelJSON            []byte
	Timeout              time.Duration
	Consistency          Consistency
}

// OpenFGABootstrapResult reports the resolved OpenFGAConfig and whether a store
// or authorization model had to be created.
type OpenFGABootstrapResult struct {
	Config       OpenFGAConfig
	StoreCreated bool
	ModelCreated bool
}

// BootstrapOpenFGA resolves (and when omitted, idempotently creates or upgrades)
// the OpenFGA store and embedded authorization model so knote serve can start
// with zero manual OpenFGA setup.
func BootstrapOpenFGA(ctx context.Context, opts OpenFGABootstrapOptions) (OpenFGABootstrapResult, error) {
	if ctx == nil {
		return OpenFGABootstrapResult{}, fmt.Errorf("%w: context is nil", ErrInvalidRequest)
	}
	if err := ctx.Err(); err != nil {
		return OpenFGABootstrapResult{}, contextFailure(err)
	}

	endpoint, err := validateOpenFGAEndpoint(opts.Endpoint)
	if err != nil {
		return OpenFGABootstrapResult{}, err
	}
	token := opts.APIToken
	if token == "" {
		var ok bool
		token, ok = os.LookupEnv(APITokenEnv)
		if !ok || token == "" || token != strings.TrimSpace(token) {
			return OpenFGABootstrapResult{}, fmt.Errorf("%w: %s must contain a non-empty API token", ErrInvalidRequest, APITokenEnv)
		}
	} else if token != strings.TrimSpace(token) {
		return OpenFGABootstrapResult{}, fmt.Errorf("%w: API token must not contain leading or trailing whitespace", ErrInvalidRequest)
	}
	if opts.Timeout <= 0 {
		return OpenFGABootstrapResult{}, fmt.Errorf("%w: timeout must be positive", ErrInvalidRequest)
	}
	consistency := opts.Consistency
	if consistency == "" {
		consistency = ConsistencyHigherConsistency
	}
	if err := consistency.validate(false); err != nil {
		return OpenFGABootstrapResult{}, err
	}

	storeID := strings.TrimSpace(opts.StoreID)
	modelID := strings.TrimSpace(opts.AuthorizationModelID)

	// Fast path: explicit store + model IDs bypass remote bootstrap calls.
	if storeID != "" && modelID != "" {
		cfg, err := normalizeOpenFGAConfig(OpenFGAConfig{
			Endpoint:             endpoint,
			StoreID:              storeID,
			AuthorizationModelID: modelID,
			Timeout:              opts.Timeout,
			Consistency:          consistency,
		})
		if err != nil {
			return OpenFGABootstrapResult{}, err
		}
		return OpenFGABootstrapResult{Config: cfg}, nil
	}

	client, err := fgaclient.NewSdkClient(&fgaclient.ClientConfiguration{
		ApiUrl:  endpoint,
		StoreId: storeID,
		Credentials: &credentials.Credentials{
			Method: credentials.CredentialsMethodApiToken,
			Config: &credentials.Config{ApiToken: token},
		},
		RetryParams: &openfga.RetryParams{MaxRetry: 0, MinWaitInMs: 1},
	})
	if err != nil {
		return OpenFGABootstrapResult{}, fmt.Errorf("configure OpenFGA bootstrap client: %w", err)
	}

	var res OpenFGABootstrapResult
	if storeID != "" {
		if err := validateStoreID(storeID); err != nil {
			return OpenFGABootstrapResult{}, err
		}
	} else {
		storeName := strings.TrimSpace(opts.StoreName)
		if err := validateStoreName(storeName); err != nil {
			return OpenFGABootstrapResult{}, err
		}
		resolvedID, created, err := resolveOrCreateOpenFGAStore(ctx, client, storeName, opts.Timeout)
		if err != nil {
			return OpenFGABootstrapResult{}, err
		}
		storeID = resolvedID
		res.StoreCreated = created
	}

	if modelID != "" {
		if err := validateModelID(modelID); err != nil {
			return OpenFGABootstrapResult{}, err
		}
	} else {
		rawModel := opts.ModelJSON
		if len(rawModel) == 0 {
			rawModel = model.AuthorizationModelJSON
		}
		resolvedModelID, created, err := resolveOrWriteOpenFGAModel(ctx, client, storeID, rawModel, opts.Timeout)
		if err != nil {
			return OpenFGABootstrapResult{}, err
		}
		modelID = resolvedModelID
		res.ModelCreated = created
	}

	cfg, err := normalizeOpenFGAConfig(OpenFGAConfig{
		Endpoint:             endpoint,
		StoreID:              storeID,
		AuthorizationModelID: modelID,
		Timeout:              opts.Timeout,
		Consistency:          consistency,
	})
	if err != nil {
		return OpenFGABootstrapResult{}, err
	}
	res.Config = cfg
	return res, nil
}

func validateOpenFGAEndpoint(raw string) (string, error) {
	cleaned := strings.TrimRight(strings.TrimSpace(raw), "/")
	endpoint, err := url.Parse(cleaned)
	if err != nil || endpoint.Host == "" || (endpoint.Scheme != "http" && endpoint.Scheme != "https") {
		return "", fmt.Errorf("%w: endpoint must be an absolute HTTP(S) URL", ErrInvalidRequest)
	}
	if endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return "", fmt.Errorf("%w: endpoint must not contain credentials, query, or fragment", ErrInvalidRequest)
	}
	if endpoint.Scheme == "http" && !isLoopbackHost(endpoint.Hostname()) {
		return "", fmt.Errorf("%w: non-loopback OpenFGA endpoints must use HTTPS", ErrInvalidRequest)
	}
	return cleaned, nil
}

func validateStoreName(name string) error {
	if len(name) < 3 || len(name) > 64 {
		return fmt.Errorf("%w: OpenFGA store name must be between 3 and 64 characters", ErrInvalidRequest)
	}
	if name != strings.TrimSpace(name) {
		return fmt.Errorf("%w: OpenFGA store name must not contain leading or trailing whitespace", ErrInvalidRequest)
	}
	return nil
}

func resolveOrCreateOpenFGAStore(
	ctx context.Context,
	client *fgaclient.OpenFgaClient,
	storeName string,
	timeout time.Duration,
) (string, bool, error) {
	pageSize := int32(100)
	continuation := ""
	var matchedIDs []string

	for page := 0; page < 1000; page++ {
		if err := ctx.Err(); err != nil {
			return "", false, contextFailure(err)
		}
		callCtx, cancel := context.WithTimeout(ctx, timeout)
		opts := fgaclient.ClientListStoresOptions{
			PageSize: &pageSize,
			Name:     openfga.PtrString(storeName),
		}
		if continuation != "" {
			tok := continuation
			opts.ContinuationToken = &tok
		}
		resp, err := client.ListStores(callCtx).Options(opts).Execute()
		cancel()
		if err != nil {
			return "", false, classifyOpenFGAError(ctx, err)
		}
		if resp == nil {
			return "", false, fmt.Errorf("%w: list stores response is nil", ErrMalformedResponse)
		}
		for _, st := range resp.GetStores() {
			if st.GetName() == storeName && st.GetId() != "" {
				matchedIDs = append(matchedIDs, st.GetId())
			}
		}
		next := resp.GetContinuationToken()
		if next == "" || next == continuation {
			break
		}
		continuation = next
	}

	if len(matchedIDs) > 0 {
		sort.Strings(matchedIDs)
		return matchedIDs[0], false, nil
	}

	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	created, err := client.CreateStore(callCtx).
		Body(fgaclient.ClientCreateStoreRequest{Name: storeName}).
		Execute()
	if err != nil {
		return "", false, classifyOpenFGAError(ctx, err)
	}
	if created == nil || strings.TrimSpace(created.GetId()) == "" {
		return "", false, fmt.Errorf("%w: create store response omitted id", ErrMalformedResponse)
	}
	return created.GetId(), true, nil
}

func resolveOrWriteOpenFGAModel(
	ctx context.Context,
	client *fgaclient.OpenFgaClient,
	storeID string,
	rawModelJSON []byte,
	timeout time.Duration,
) (string, bool, error) {
	var want openfga.WriteAuthorizationModelRequest
	if err := json.Unmarshal(rawModelJSON, &want); err != nil {
		return "", false, fmt.Errorf("%w: decode authorization model JSON: %v", ErrInvalidRequest, err)
	}
	wantCanonical, err := canonicalModelSpecBytes(want.SchemaVersion, want.TypeDefinitions, want.Conditions)
	if err != nil {
		return "", false, fmt.Errorf("%w: canonicalize desired model: %v", ErrInvalidRequest, err)
	}

	callCtx, cancel := context.WithTimeout(ctx, timeout)
	latestResp, readErr := client.ReadLatestAuthorizationModel(callCtx).
		Options(fgaclient.ClientReadLatestAuthorizationModelOptions{
			StoreId: openfga.PtrString(storeID),
		}).
		Execute()
	cancel()

	if readErr == nil && latestResp != nil && latestResp.AuthorizationModel != nil {
		existing := latestResp.AuthorizationModel
		if existing.GetId() != "" {
			gotCanonical, canonErr := canonicalModelSpecBytes(
				existing.SchemaVersion, existing.TypeDefinitions, existing.Conditions,
			)
			if canonErr == nil && bytes.Equal(gotCanonical, wantCanonical) {
				return existing.GetId(), false, nil
			}
		}
	} else if readErr != nil && !isOpenFGANotFound(readErr) {
		return "", false, classifyOpenFGAError(ctx, readErr)
	}

	writeCtx, writeCancel := context.WithTimeout(ctx, timeout)
	defer writeCancel()
	writeResp, err := client.WriteAuthorizationModel(writeCtx).
		Body(want).
		Options(fgaclient.ClientWriteAuthorizationModelOptions{
			StoreId: openfga.PtrString(storeID),
		}).
		Execute()
	if err != nil {
		return "", false, classifyOpenFGAError(ctx, err)
	}
	if writeResp == nil || strings.TrimSpace(writeResp.GetAuthorizationModelId()) == "" {
		return "", false, fmt.Errorf("%w: write authorization model omitted id", ErrMalformedResponse)
	}
	return writeResp.GetAuthorizationModelId(), true, nil
}

func canonicalModelSpecBytes(
	schemaVersion string,
	typeDefs []openfga.TypeDefinition,
	conditions *map[string]openfga.Condition,
) ([]byte, error) {
	var normConds *map[string]openfga.Condition
	if conditions != nil && len(*conditions) > 0 {
		normConds = conditions
	}
	spec := openfga.WriteAuthorizationModelRequest{
		SchemaVersion:   schemaVersion,
		TypeDefinitions: typeDefs,
		Conditions:      normConds,
	}
	rawBytes, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}
	var decoded any
	if err := json.Unmarshal(rawBytes, &decoded); err != nil {
		return nil, err
	}
	cleaned, _ := pruneOpenFGAModelDefaults(decoded, "")
	return json.Marshal(cleaned)
}

// pruneOpenFGAModelDefaults strips protobuf-hydrated zero/empty defaults that
// OpenFGA servers emit when reading back authorization models (such as empty
// relations, metadata: null, object: "", condition: "", module: "",
// source_info: null, directly_related_user_types: [], conditions: {}), while
// preserving semantically meaningful empty AST marker objects ("this": {} and
// "wildcard": {}).
func pruneOpenFGAModelDefaults(v any, key string) (any, bool) {
	switch val := v.(type) {
	case nil:
		return nil, false
	case string:
		if val == "" {
			return nil, false
		}
		return val, true
	case []any:
		out := make([]any, 0, len(val))
		for _, elem := range val {
			if pruned, keep := pruneOpenFGAModelDefaults(elem, ""); keep {
				out = append(out, pruned)
			}
		}
		if len(out) == 0 {
			return nil, false
		}
		return out, true
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, elem := range val {
			if pruned, keep := pruneOpenFGAModelDefaults(elem, k); keep {
				out[k] = pruned
			}
		}
		if len(out) == 0 {
			if key == "this" || key == "wildcard" {
				return out, true
			}
			return nil, false
		}
		return out, true
	default:
		return val, true
	}
}

func isOpenFGANotFound(err error) bool {
	var statusErr openFGAStatusCodeError
	if errors.As(err, &statusErr) {
		return statusErr.ResponseStatusCode() == http.StatusNotFound
	}
	return false
}
