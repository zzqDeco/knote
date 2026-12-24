package hybrid

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"sync"

	"github.com/zzqDeco/knote/internal/knowledge/primitive"
	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/internal/repository"
)

const (
	// Mode identifies the pure-Go hybrid primitive backend in primitive results.
	Mode = "hybrid"

	bm25K1 = 1.2
	bm25B  = 0.75
)

// Synthesizer optionally synthesizes an answer from already-authorized and
// digest-verified evidence. When nil, Generate returns primitive.ErrUnsupportedPrimitive
// so Evidence-First callers (such as MCP clients) never require inner LLM calls.
type Synthesizer func(ctx context.Context, req primitive.GenerateRequest) (string, error)

// Options configures a pure-Go hybrid primitive engine over a verified
// SelectedArtifactReader.
type Options struct {
	Reader       repository.SelectedArtifactReader
	VectorScorer VectorScorer
	Synthesizer  Synthesizer
}

// Engine implements primitive.Backend directly in Go over the selected,
// digest-verified immutable artifact bundle with zero Python subprocesses on the
// query hot path.
type Engine struct {
	reader       repository.SelectedArtifactReader
	vectorScorer VectorScorer
	synthesizer  Synthesizer

	mu                 sync.RWMutex
	cachedKey          [sha256.Size]byte
	cachedValid        bool
	cachedPointerValid bool
	cachedPointer      protocol.ArtifactCurrentPointer
	cachedSnapshot     verifiedBundleSnapshot
}

type claimRow struct {
	ClaimResourceID          protocol.ResourceID
	SubjectResourceID        protocol.ResourceID
	PredicateKey             protocol.ClaimPredicateKey
	ObjectResourceID         protocol.ResourceID
	SourceDocumentResourceID protocol.ResourceID
	Derivation               protocol.DerivationMode
}

type verifiedBundleSnapshot struct {
	projectionVersion  string
	allResources       []protocol.ResourceHandle
	byResourceID       map[protocol.ResourceID]protocol.ResourceHandle
	claims             []claimRow
	textByID           map[protocol.ResourceID]string
	docs               map[protocol.ResourceID]tokenizedDoc
	postings           map[string][]protocol.ResourceID
	embeddingsModel    string
	embeddingsByDigest map[protocol.ContentDigest][]float64
}

// New creates a pure-Go hybrid primitive backend.
func New(opts Options) (*Engine, error) {
	if opts.Reader == nil {
		return nil, fmt.Errorf("hybrid engine requires a selected artifact reader")
	}
	return &Engine{
		reader:       opts.Reader,
		vectorScorer: opts.VectorScorer,
		synthesizer:  opts.Synthesizer,
	}, nil
}

// Discover returns a sorted, paginated slice of body-free resource handles
// directly from the verified selected graph bindings.
func (e *Engine) Discover(ctx context.Context, req primitive.DiscoverRequest) (primitive.DiscoverResult, error) {
	if err := req.Validate(); err != nil {
		return primitive.DiscoverResult{}, err
	}
	snap, err := e.loadSnapshot(ctx)
	if err != nil {
		return primitive.DiscoverResult{}, err
	}
	typeAllowed := make(map[protocol.ResourceType]struct{}, len(req.ResourceTypes))
	for _, resourceType := range req.ResourceTypes {
		typeAllowed[resourceType] = struct{}{}
	}

	matched := make([]protocol.ResourceHandle, 0, req.Limit+1)
	complete := true
	for _, resource := range snap.allResources {
		if _, ok := typeAllowed[resource.Type]; !ok {
			continue
		}
		if req.AfterResourceID != "" && resource.ResourceID <= req.AfterResourceID {
			continue
		}
		if resource.TenantID != req.Authorization.TenantID ||
			resource.KnowledgeBaseID != req.Authorization.KnowledgeBaseID {
			return primitive.DiscoverResult{}, fmt.Errorf("%w: discovered resource is outside authorization scope", primitive.ErrInvalidGraphBinding)
		}
		if len(matched) == req.Limit {
			complete = false
			break
		}
		matched = append(matched, resource)
	}

	result := primitive.DiscoverResult{
		Mode:      Mode,
		Resources: matched,
		Complete:  complete,
	}
	if err := result.ValidateFor(req); err != nil {
		return primitive.DiscoverResult{}, err
	}
	return result, nil
}

// Retrieve scores and ranks ONLY the pre-authorized req.AllowedResources using
// scoped BM25 (computing N, avgdl, and df exclusively over req.AllowedResources)
// and optional pre-filtered vector RRF fusion.
func (e *Engine) Retrieve(ctx context.Context, req primitive.RetrieveRequest) (primitive.RetrieveResult, error) {
	if err := req.Validate(); err != nil {
		return primitive.RetrieveResult{}, err
	}
	snap, err := e.loadSnapshot(ctx)
	if err != nil {
		return primitive.RetrieveResult{}, err
	}

	allowedIDs := make([]protocol.ResourceID, len(req.AllowedResources))
	scopedTexts := make(map[protocol.ResourceID]string, len(req.AllowedResources))
	for index, handle := range req.AllowedResources {
		selected, ok := snap.byResourceID[handle.ResourceID]
		if !ok || selected != handle {
			return primitive.RetrieveResult{}, fmt.Errorf("%w: allowed resource %s is stale or absent", primitive.ErrInvalidGraphBinding, handle.ResourceID)
		}
		allowedIDs[index] = handle.ResourceID
		if text, exists := snap.textByID[handle.ResourceID]; exists {
			scopedTexts[handle.ResourceID] = text
		}
	}

	bm25Scores := scoreScopedBM25(req.Query, allowedIDs, snap.docs, snap.postings)
	finalScores := bm25Scores
	if e.vectorScorer != nil {
		var (
			vectorScores map[protocol.ResourceID]float64
			err          error
		)
		if bundleScorer, ok := e.vectorScorer.(BundleVectorScorer); ok && len(snap.embeddingsByDigest) > 0 {
			vectorScores, err = bundleScorer.ScoreWithPrecomputed(
				ctx, req.Query, req.AllowedResources, scopedTexts, snap.embeddingsModel, snap.embeddingsByDigest,
			)
		} else {
			vectorScores, err = e.vectorScorer.Score(ctx, req.Query, req.AllowedResources, scopedTexts)
		}
		if err != nil {
			return primitive.RetrieveResult{}, fmt.Errorf("%w: vector scoring failed", primitive.ErrPrimitiveUnavailable)
		}
		if len(vectorScores) > 0 {
			finalScores = FuseRRF(bm25Scores, vectorScores, allowedIDs)
		}
	}

	candidates := make([]primitive.CandidateHandle, 0, len(allowedIDs))
	for _, handle := range req.AllowedResources {
		score := finalScores[handle.ResourceID]
		if score <= 0 {
			continue
		}
		if score > 1 {
			score = 1
		}
		candidates = append(candidates, primitive.CandidateHandle{
			Resource: handle,
			Score:    score,
		})
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Score != candidates[j].Score {
			return candidates[i].Score > candidates[j].Score
		}
		return candidates[i].Resource.ResourceID < candidates[j].Resource.ResourceID
	})
	if len(candidates) > req.Limit {
		candidates = candidates[:req.Limit]
	}

	result := primitive.RetrieveResult{
		Mode:       Mode,
		Candidates: candidates,
	}
	if err := result.ValidateFor(req); err != nil {
		return primitive.RetrieveResult{}, err
	}
	return result, nil
}

// Expand executes one deterministic structural hop over the verified selected
// claim bindings matching the compiled GraphOperationDescriptor plan.
func (e *Engine) Expand(ctx context.Context, req primitive.ExpandRequest) (primitive.ExpandResult, error) {
	if err := req.Validate(); err != nil {
		return primitive.ExpandResult{}, err
	}
	snap, err := e.loadSnapshot(ctx)
	if err != nil {
		return primitive.ExpandResult{}, err
	}

	plan := req.Operation.Parameters
	if plan.ProjectionVersion != snap.projectionVersion ||
		plan.IdentityVersion != protocol.GraphBindingContractVersion {
		return primitive.ExpandResult{}, fmt.Errorf("%w: expand operation projection or identity version mismatch", primitive.ErrInvalidGraphBinding)
	}

	frontierScores := make(map[protocol.ResourceID]float64, len(req.Frontier))
	for _, candidate := range req.Frontier {
		selected, ok := snap.byResourceID[candidate.Resource.ResourceID]
		if !ok || selected != candidate.Resource {
			return primitive.ExpandResult{}, fmt.Errorf("%w: frontier resource %s is stale or absent", primitive.ErrInvalidGraphBinding, candidate.Resource.ResourceID)
		}
		frontierScores[candidate.Resource.ResourceID] = candidate.Score
	}

	predicates := make(map[protocol.ClaimPredicateKey]struct{}, len(plan.PredicateKeys))
	for _, key := range plan.PredicateKeys {
		predicates[key] = struct{}{}
	}
	kinds := make(map[protocol.GraphResourceKind]struct{}, len(plan.ResourceKinds))
	for _, kind := range plan.ResourceKinds {
		kinds[kind] = struct{}{}
	}

	matching := make([]claimRow, 0)
	for _, claim := range snap.claims {
		if _, ok := predicates[claim.PredicateKey]; !ok {
			continue
		}
		if !claimMatchesFilters(claim, plan.Filters) {
			continue
		}
		claimRes, okClaim := snap.byResourceID[claim.ClaimResourceID]
		objRes, okObj := snap.byResourceID[claim.ObjectResourceID]
		if !okClaim || !okObj {
			return primitive.ExpandResult{}, fmt.Errorf("%w: selected source-backed Claim binding is incomplete", primitive.ErrInvalidGraphBinding)
		}
		if claimRes.Type != protocol.ResourceClaim || objRes.Type != protocol.ResourceEntity {
			return primitive.ExpandResult{}, fmt.Errorf("%w: selected source-backed Claim binding has an unsupported edge shape", primitive.ErrInvalidGraphBinding)
		}
		if req.Phase == primitive.ExpandPhaseEntityToClaim {
			if _, ok := frontierScores[claim.SubjectResourceID]; !ok {
				continue
			}
			_, allowClaim := kinds[protocol.GraphResourceClaim]
			_, allowObj := kinds[protocol.GraphResourceKind(objRes.Type)]
			if !allowClaim && !allowObj {
				continue
			}
		} else {
			if _, ok := frontierScores[claim.ClaimResourceID]; !ok {
				continue
			}
			if _, allowObj := kinds[protocol.GraphResourceKind(objRes.Type)]; !allowObj {
				continue
			}
		}
		matching = append(matching, claim)
	}

	sort.SliceStable(matching, func(i, j int) bool {
		return compareClaimRows(matching[i], matching[j], plan.Order) < 0
	})

	selectedTargets := make(map[protocol.ResourceID]struct{})
	for _, claim := range matching {
		targetID := claim.ObjectResourceID
		if req.Phase == primitive.ExpandPhaseEntityToClaim {
			targetID = claim.ClaimResourceID
		}
		if _, seen := selectedTargets[targetID]; seen {
			continue
		}
		if len(selectedTargets) == req.Limit {
			return primitive.ExpandResult{}, fmt.Errorf("%w: expansion candidate limit exceeded", primitive.ErrInvalidPrimitiveResponse)
		}
		selectedTargets[targetID] = struct{}{}
	}

	candidateScores := make(map[protocol.ResourceID]float64, len(selectedTargets))
	expansions := make([]primitive.ExpansionHandle, 0, len(matching))
	for _, claim := range matching {
		sourceID := claim.ClaimResourceID
		targetID := claim.ObjectResourceID
		if req.Phase == primitive.ExpandPhaseEntityToClaim {
			sourceID = claim.SubjectResourceID
			targetID = claim.ClaimResourceID
		}
		if _, ok := selectedTargets[targetID]; !ok {
			continue
		}
		score := frontierScores[sourceID]
		if existing, ok := candidateScores[targetID]; !ok || score > existing {
			candidateScores[targetID] = score
		}
		expansions = append(expansions, primitive.ExpansionHandle{
			FromResourceID:  sourceID,
			ToResourceID:    targetID,
			ClaimResourceID: claim.ClaimResourceID,
			PredicateKey:    claim.PredicateKey,
			Hop:             1,
		})
	}

	candidates := make([]primitive.CandidateHandle, 0, len(candidateScores))
	for targetID, score := range candidateScores {
		candidates = append(candidates, primitive.CandidateHandle{
			Resource: snap.byResourceID[targetID],
			Score:    score,
		})
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Score != candidates[j].Score {
			return candidates[i].Score > candidates[j].Score
		}
		return candidates[i].Resource.ResourceID < candidates[j].Resource.ResourceID
	})
	sort.Slice(expansions, func(i, j int) bool {
		left, right := expansions[i], expansions[j]
		if left.Hop != right.Hop {
			return left.Hop < right.Hop
		}
		if left.FromResourceID != right.FromResourceID {
			return left.FromResourceID < right.FromResourceID
		}
		if left.ToResourceID != right.ToResourceID {
			return left.ToResourceID < right.ToResourceID
		}
		if left.ClaimResourceID != right.ClaimResourceID {
			return left.ClaimResourceID < right.ClaimResourceID
		}
		return left.PredicateKey < right.PredicateKey
	})

	result := primitive.ExpandResult{
		Mode:       Mode,
		Candidates: candidates,
		Expansions: expansions,
	}
	if err := result.ValidateFor(req); err != nil {
		return primitive.ExpandResult{}, err
	}
	return result, nil
}

// Generate synthesizes an answer from already-authorized evidence if a
// Synthesizer was configured, reconstructing Citations, EvidenceResourceIDs,
// and Trace solely from the validated request evidence.
func (e *Engine) Generate(ctx context.Context, req primitive.GenerateRequest) (primitive.GenerateResult, error) {
	if err := req.Validate(); err != nil {
		return primitive.GenerateResult{}, err
	}
	if e.synthesizer == nil {
		return primitive.GenerateResult{}, primitive.ErrUnsupportedPrimitive
	}
	answer, err := e.synthesizer(ctx, req.Clone())
	if err != nil || strings.TrimSpace(answer) == "" {
		return primitive.GenerateResult{}, primitive.ErrPrimitiveUnavailable
	}
	citations := make([]primitive.CitationHandle, len(req.Evidence))
	evidenceIDs := make([]protocol.ResourceID, len(req.Evidence))
	for index, item := range req.Evidence {
		citations[index] = primitive.CitationHandle{
			Handle:     item.CitationHandle,
			ResourceID: item.Resource.ResourceID,
		}
		evidenceIDs[index] = item.Resource.ResourceID
	}
	result := primitive.GenerateResult{
		Mode:                Mode,
		Answer:              answer,
		Citations:           citations,
		EvidenceResourceIDs: evidenceIDs,
		Trace: primitive.GenerationTrace{
			ResourceIDs: append([]protocol.ResourceID(nil), evidenceIDs...),
			Count:       len(evidenceIDs),
		},
	}
	if err := result.ValidateFor(req); err != nil {
		return primitive.GenerateResult{}, err
	}
	return result, nil
}

func (e *Engine) loadSnapshot(ctx context.Context) (verifiedBundleSnapshot, error) {
	if e == nil || e.reader == nil {
		return verifiedBundleSnapshot{}, fmt.Errorf("%w: hybrid engine is unavailable", primitive.ErrInvalidGraphBinding)
	}
	if ctx == nil {
		return verifiedBundleSnapshot{}, fmt.Errorf("%w: context is required", primitive.ErrInvalidGraphBinding)
	}
	if err := ctx.Err(); err != nil {
		return verifiedBundleSnapshot{}, err
	}
	if pointerReader, ok := e.reader.(repository.SelectedArtifactPointerReader); ok {
		return e.loadSnapshotByPointer(ctx, pointerReader)
	}
	return e.loadSnapshotByMetadata(ctx)
}

func (e *Engine) loadSnapshotByPointer(
	ctx context.Context,
	pointerReader repository.SelectedArtifactPointerReader,
) (verifiedBundleSnapshot, error) {
	pointer, err := pointerReader.ReadCurrentArtifactPointer(ctx)
	if err != nil {
		return verifiedBundleSnapshot{}, fmt.Errorf("%w: selected pointer unavailable", primitive.ErrInvalidGraphBinding)
	}
	if err := pointer.Validate(); err != nil {
		return verifiedBundleSnapshot{}, fmt.Errorf("%w: selected pointer invalid", primitive.ErrInvalidGraphBinding)
	}

	e.mu.RLock()
	if e.cachedValid && e.cachedPointerValid && e.cachedPointer == pointer {
		snap := e.cachedSnapshot
		e.mu.RUnlock()
		return snap, nil
	}
	e.mu.RUnlock()

	snapshot, err := e.reader.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		return verifiedBundleSnapshot{}, fmt.Errorf("%w: selected bundle unavailable", primitive.ErrInvalidGraphBinding)
	}
	if err := snapshot.Validate(); err != nil {
		return verifiedBundleSnapshot{}, fmt.Errorf("%w: selected bundle validation failed", primitive.ErrInvalidGraphBinding)
	}
	if snapshot.Manifest.ProjectionID != pointer.ProjectionID ||
		snapshot.Manifest.ProjectionVersion != pointer.ProjectionVersion {
		return verifiedBundleSnapshot{}, fmt.Errorf("%w: selected bundle changed during verification", primitive.ErrInvalidGraphBinding)
	}
	built, err := buildVerifiedBundleSnapshot(snapshot)
	if err != nil {
		return verifiedBundleSnapshot{}, err
	}
	key, err := manifestFingerprint(snapshot.Manifest)
	if err != nil {
		return verifiedBundleSnapshot{}, err
	}
	pointer2, err := pointerReader.ReadCurrentArtifactPointer(ctx)
	if err != nil {
		return verifiedBundleSnapshot{}, fmt.Errorf("%w: selected pointer unavailable", primitive.ErrInvalidGraphBinding)
	}
	if pointer2 != pointer {
		return verifiedBundleSnapshot{}, fmt.Errorf("%w: selected bundle changed during verification", primitive.ErrInvalidGraphBinding)
	}

	e.mu.Lock()
	e.cachedKey = key
	e.cachedPointer = pointer
	e.cachedPointerValid = true
	e.cachedSnapshot = built
	e.cachedValid = true
	e.mu.Unlock()
	return built, nil
}

func (e *Engine) loadSnapshotByMetadata(ctx context.Context) (verifiedBundleSnapshot, error) {
	metadata, err := e.reader.ReadCurrentArtifactMetadata(ctx)
	if err != nil {
		return verifiedBundleSnapshot{}, fmt.Errorf("%w: selected metadata unavailable", primitive.ErrInvalidGraphBinding)
	}
	if err := metadata.Validate(); err != nil {
		return verifiedBundleSnapshot{}, fmt.Errorf("%w: selected metadata invalid", primitive.ErrInvalidGraphBinding)
	}
	key, err := manifestFingerprint(metadata.Manifest)
	if err != nil {
		return verifiedBundleSnapshot{}, err
	}

	e.mu.RLock()
	if e.cachedValid && e.cachedKey == key {
		snap := e.cachedSnapshot
		e.mu.RUnlock()
		return snap, nil
	}
	e.mu.RUnlock()

	snapshot, err := e.reader.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		return verifiedBundleSnapshot{}, fmt.Errorf("%w: selected bundle unavailable", primitive.ErrInvalidGraphBinding)
	}
	if err := snapshot.Validate(); err != nil {
		return verifiedBundleSnapshot{}, fmt.Errorf("%w: selected bundle validation failed", primitive.ErrInvalidGraphBinding)
	}
	bundleKey, err := manifestFingerprint(snapshot.Manifest)
	if err != nil {
		return verifiedBundleSnapshot{}, err
	}
	if bundleKey != key {
		return verifiedBundleSnapshot{}, fmt.Errorf("%w: selected bundle changed during verification", primitive.ErrInvalidGraphBinding)
	}

	built, err := buildVerifiedBundleSnapshot(snapshot)
	if err != nil {
		return verifiedBundleSnapshot{}, err
	}

	e.mu.Lock()
	e.cachedKey = key
	e.cachedPointerValid = false
	e.cachedSnapshot = built
	e.cachedValid = true
	e.mu.Unlock()
	return built, nil
}

func buildVerifiedBundleSnapshot(snapshot repository.SelectedArtifactBundle) (verifiedBundleSnapshot, error) {
	if !protocol.IsSupportedGraphBindingContractVersion(snapshot.Manifest.GraphBindingContractVersion) {
		return verifiedBundleSnapshot{}, fmt.Errorf("%w: selected bundle has no graph binding contract", primitive.ErrInvalidGraphBinding)
	}

	graphBindings, err := decodeJSONL[protocol.GraphResourceBinding](snapshot.Files[protocol.GraphBindingsArtifactPath])
	if err != nil {
		return verifiedBundleSnapshot{}, fmt.Errorf("%w: decode graph bindings", primitive.ErrInvalidGraphBinding)
	}
	claimBindings, err := decodeJSONL[protocol.ClaimTripleBinding](snapshot.Files[protocol.ClaimBindingsArtifactPath])
	if err != nil {
		return verifiedBundleSnapshot{}, fmt.Errorf("%w: decode claim bindings", primitive.ErrInvalidGraphBinding)
	}
	if snapshot.Manifest.GraphBindingContractVersion == protocol.GraphBindingContractVersionV1 {
		graphBindings, claimBindings, err = protocol.UpgradeGraphBindingContract(graphBindings, claimBindings)
		if err != nil {
			return verifiedBundleSnapshot{}, fmt.Errorf("%w: upgrade v1 graph contract", primitive.ErrInvalidGraphBinding)
		}
	}
	if err := protocol.ValidateGraphResourceBindings(graphBindings); err != nil {
		return verifiedBundleSnapshot{}, fmt.Errorf("%w: invalid graph bindings", primitive.ErrInvalidGraphBinding)
	}
	if err := protocol.ValidateClaimTripleBindings(graphBindings, claimBindings); err != nil {
		return verifiedBundleSnapshot{}, fmt.Errorf("%w: invalid claim bindings", primitive.ErrInvalidGraphBinding)
	}

	byResourceID := make(map[protocol.ResourceID]protocol.ResourceHandle, len(graphBindings))
	byGraphID := make(map[protocol.GraphObjectID]protocol.ResourceHandle, len(graphBindings))
	allResources := make([]protocol.ResourceHandle, len(graphBindings))
	for index, binding := range graphBindings {
		byResourceID[binding.Resource.ResourceID] = binding.Resource
		byGraphID[binding.GraphObjectID] = binding.Resource
		allResources[index] = binding.Resource
	}
	sort.Slice(allResources, func(i, j int) bool {
		return allResources[i].ResourceID < allResources[j].ResourceID
	})

	claims := make([]claimRow, 0, len(claimBindings))
	for _, binding := range claimBindings {
		claimHandle, ok := byGraphID[binding.Claim]
		if !ok {
			return verifiedBundleSnapshot{}, fmt.Errorf("%w: claim binding missing graph object", primitive.ErrInvalidGraphBinding)
		}
		claims = append(claims, claimRow{
			ClaimResourceID:          claimHandle.ResourceID,
			SubjectResourceID:        binding.SubjectResourceID,
			PredicateKey:             binding.PredicateKey,
			ObjectResourceID:         binding.ObjectResourceID,
			SourceDocumentResourceID: binding.SourceDocumentResourceID,
			Derivation:               binding.Derivation,
		})
	}

	textByID, err := extractResourceTexts(snapshot.Files)
	if err != nil {
		return verifiedBundleSnapshot{}, fmt.Errorf("%w: extract bundle text", primitive.ErrInvalidGraphBinding)
	}
	resourceIDs := make([]protocol.ResourceID, 0, len(textByID))
	for resourceID := range textByID {
		resourceIDs = append(resourceIDs, resourceID)
	}
	sort.Slice(resourceIDs, func(i, j int) bool {
		return resourceIDs[i] < resourceIDs[j]
	})
	docs := make(map[protocol.ResourceID]tokenizedDoc, len(textByID))
	postings := make(map[string][]protocol.ResourceID)
	for _, resourceID := range resourceIDs {
		doc := tokenizeText(textByID[resourceID])
		docs[resourceID] = doc
		for token := range doc.tf {
			postings[token] = append(postings[token], resourceID)
		}
	}

	var (
		embeddingsModel    string
		embeddingsByDigest map[protocol.ContentDigest][]float64
	)
	if rawEmbeddings, ok := snapshot.Files[protocol.EmbeddingsArtifactPath]; ok {
		embeddingRecords, err := decodeJSONL[protocol.EmbeddingRecord](rawEmbeddings)
		if err != nil {
			return verifiedBundleSnapshot{}, fmt.Errorf("%w: decode embeddings", primitive.ErrInvalidGraphBinding)
		}
		if err := protocol.ValidateEmbeddingRecords(embeddingRecords); err != nil {
			return verifiedBundleSnapshot{}, fmt.Errorf("%w: invalid embeddings", primitive.ErrInvalidGraphBinding)
		}
		if len(embeddingRecords) > 0 {
			embeddingsModel = embeddingRecords[0].Model
			embeddingsByDigest = make(map[protocol.ContentDigest][]float64, len(embeddingRecords))
			for _, record := range embeddingRecords {
				embeddingsByDigest[record.ContentDigest] = record.Vector
			}
		}
	}

	return verifiedBundleSnapshot{
		projectionVersion:  snapshot.Manifest.ProjectionVersion,
		allResources:       allResources,
		byResourceID:       byResourceID,
		claims:             claims,
		textByID:           textByID,
		docs:               docs,
		postings:           postings,
		embeddingsModel:    embeddingsModel,
		embeddingsByDigest: embeddingsByDigest,
	}, nil
}

func extractResourceTexts(files map[string][]byte) (map[protocol.ResourceID]string, error) {
	texts := make(map[protocol.ResourceID]string)

	documents, err := decodeJSONL[protocol.Document](files["documents.jsonl"])
	if err != nil {
		return nil, err
	}
	for _, doc := range documents {
		title := strings.TrimSpace(doc.Title)
		if title == "" {
			title = doc.Path
		}
		texts[protocol.ResourceID(doc.DocumentID)] = title
	}

	chunks, err := decodeJSONL[protocol.Chunk](files["chunks.jsonl"])
	if err != nil {
		return nil, err
	}
	for _, chunk := range chunks {
		texts[protocol.ResourceID(chunk.ChunkID)] = chunk.Text
	}

	entities, err := decodeJSONL[protocol.Entity](files["entities.jsonl"])
	if err != nil {
		return nil, err
	}
	for _, entity := range entities {
		texts[protocol.ResourceID(entity.EntityID)] = entity.Name
	}

	claims, err := decodeJSONL[protocol.Claim](files["claims.jsonl"])
	if err != nil {
		return nil, err
	}
	for _, claim := range claims {
		texts[protocol.ResourceID(claim.ClaimID)] = claim.Text
	}

	summaries, err := decodeJSONL[protocol.Summary](files["summaries.jsonl"])
	if err != nil {
		return nil, err
	}
	for _, summary := range summaries {
		texts[protocol.ResourceID(summary.SummaryID)] = summary.Text
	}

	return texts, nil
}

// scoreScopedBM25 calculates Okapi BM25 strictly inside allowedIDs using the
// snapshot's inverted postings lists so unauthorized documents never influence
// N, avgdl, or term document frequency.
func scoreScopedBM25(
	query string,
	allowedIDs []protocol.ResourceID,
	docs map[protocol.ResourceID]tokenizedDoc,
	postings map[string][]protocol.ResourceID,
) map[protocol.ResourceID]float64 {
	qTerms := uniqueQueryTerms(query)
	if len(qTerms) == 0 || len(allowedIDs) == 0 {
		return nil
	}

	docCount := len(allowedIDs)
	allowedSet := make(map[protocol.ResourceID]struct{}, docCount)
	totalLen := 0
	for _, id := range allowedIDs {
		allowedSet[id] = struct{}{}
		totalLen += docs[id].length
	}
	if totalLen == 0 {
		return nil
	}
	avgdl := float64(totalLen) / float64(docCount)

	rawScores := make(map[protocol.ResourceID]float64)
	matched := make([]protocol.ResourceID, 0)
	for _, term := range qTerms {
		posting := postings[term]
		if len(posting) == 0 {
			continue
		}
		matched = matched[:0]
		for _, id := range posting {
			if _, ok := allowedSet[id]; ok {
				matched = append(matched, id)
			}
		}
		freq := len(matched)
		if freq == 0 {
			continue
		}
		termIDF := math.Log(1.0 + (float64(docCount)-float64(freq)+0.5)/(float64(freq)+0.5))
		for _, id := range matched {
			doc := docs[id]
			if doc.length == 0 {
				continue
			}
			tf := doc.tf[term]
			if tf == 0 {
				continue
			}
			lengthNorm := bm25K1 * (1.0 - bm25B + bm25B*(float64(doc.length)/avgdl))
			tfFloat := float64(tf)
			rawScores[id] += termIDF * (tfFloat * (bm25K1 + 1.0)) / (tfFloat + lengthNorm)
		}
	}
	if len(rawScores) == 0 {
		return nil
	}

	scores := make(map[protocol.ResourceID]float64, len(rawScores))
	for id, raw := range rawScores {
		if raw > 0 {
			scores[id] = raw / (raw + 1.0)
		}
	}
	if len(scores) == 0 {
		return nil
	}
	return scores
}

func claimMatchesFilters(claim claimRow, filters []protocol.GraphFilter) bool {
	for _, filter := range filters {
		switch filter.Kind {
		case protocol.GraphFilterDerivationIn:
			if !containsDerivation(filter.Derivations, claim.Derivation) {
				return false
			}
		case protocol.GraphFilterClaimIDIn:
			if !containsResourceID(filter.ResourceIDs, claim.ClaimResourceID) {
				return false
			}
		case protocol.GraphFilterObjectIDIn:
			if !containsResourceID(filter.ResourceIDs, claim.ObjectResourceID) {
				return false
			}
		case protocol.GraphFilterSourceDocumentIDIn:
			if !containsResourceID(filter.ResourceIDs, claim.SourceDocumentResourceID) {
				return false
			}
		case protocol.GraphFilterSubjectIDIn:
			if !containsResourceID(filter.ResourceIDs, claim.SubjectResourceID) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func compareClaimRows(left, right claimRow, order []protocol.GraphOrder) int {
	for _, item := range order {
		var lVal, rVal string
		switch item.Key {
		case protocol.GraphSortClaimID:
			lVal, rVal = string(left.ClaimResourceID), string(right.ClaimResourceID)
		case protocol.GraphSortObjectID:
			lVal, rVal = string(left.ObjectResourceID), string(right.ObjectResourceID)
		case protocol.GraphSortPredicateKey:
			lVal, rVal = string(left.PredicateKey), string(right.PredicateKey)
		case protocol.GraphSortSourceDocumentID:
			lVal, rVal = string(left.SourceDocumentResourceID), string(right.SourceDocumentResourceID)
		case protocol.GraphSortSubjectID:
			lVal, rVal = string(left.SubjectResourceID), string(right.SubjectResourceID)
		}
		if lVal == rVal {
			continue
		}
		cmp := -1
		if lVal > rVal {
			cmp = 1
		}
		if item.Direction == protocol.GraphSortDescending {
			cmp = -cmp
		}
		return cmp
	}
	return 0
}

func containsDerivation(list []protocol.DerivationMode, target protocol.DerivationMode) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func containsResourceID(list []protocol.ResourceID, target protocol.ResourceID) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func manifestFingerprint(manifest protocol.ArtifactBundleManifest) ([sha256.Size]byte, error) {
	encoded, err := json.Marshal(manifest)
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("fingerprint artifact manifest: %w", err)
	}
	return sha256.Sum256(encoded), nil
}

func decodeJSONL[T any](data []byte) ([]T, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var items []T
	for {
		var item T
		if err := decoder.Decode(&item); err != nil {
			if err == io.EOF {
				break
			}
			return nil, err
		}
		items = append(items, item)
	}
	return items, nil
}
