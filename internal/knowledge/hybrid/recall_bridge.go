package hybrid

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/zzqDeco/knote/internal/controlstore"
	"github.com/zzqDeco/knote/internal/knowledge/primitive"
	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/pkg/recall"
)

const (
	defaultRecallCandidatePoolSize = 64
	maxRecallCandidatePoolSize     = 1000
)

// RecallPluginEvent carries content-free operational telemetry for one recall
// plugin invocation or ModeIndexed catalog sync.
type RecallPluginEvent struct {
	KnowledgeBaseID string
	PluginName      string
	Mode            recall.DataMode
	Policy          recall.CombinePolicy
	Outcome         string // "ok" | "fallback" | "sync_ok" | "sync_error"
	Duration        time.Duration
	Err             error
}

// RecallObserverFunc receives content-free plugin execution events.
type RecallObserverFunc func(RecallPluginEvent)

// RecallPluginOptions attaches a pluggable recall.Plugin onto CatalogEngine
// while retaining built-in pure-Go BM25F (+ optional vector) fallback or RRF fusion.
type RecallPluginOptions struct {
	Plugin            recall.Plugin
	Policy            recall.CombinePolicy
	CandidatePoolSize int
	Observer          RecallObserverFunc
}

func normalizeRecallPluginOptions(opts *RecallPluginOptions) (*RecallPluginOptions, error) {
	if opts == nil || opts.Plugin == nil {
		return nil, nil
	}
	if err := opts.Plugin.Mode().Validate(); err != nil {
		return nil, err
	}
	policy := opts.Policy
	if policy == "" {
		policy = recall.PolicyFallback
	}
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	poolSize := opts.CandidatePoolSize
	if poolSize == 0 {
		poolSize = defaultRecallCandidatePoolSize
	}
	if poolSize < 1 || poolSize > maxRecallCandidatePoolSize {
		return nil, fmt.Errorf("recall candidate pool size must be between 1 and %d", maxRecallCandidatePoolSize)
	}
	return &RecallPluginOptions{
		Plugin:            opts.Plugin,
		Policy:            policy,
		CandidatePoolSize: poolSize,
		Observer:          opts.Observer,
	}, nil
}

func (e *CatalogEngine) emitRecallEvent(outcome string, duration time.Duration, err error) {
	if e.recallOpts == nil || e.recallOpts.Observer == nil || e.recallOpts.Plugin == nil {
		return
	}
	e.recallOpts.Observer(RecallPluginEvent{
		KnowledgeBaseID: e.kbID,
		PluginName:      e.recallOpts.Plugin.Name(),
		Mode:            e.recallOpts.Plugin.Mode(),
		Policy:          e.recallOpts.Policy,
		Outcome:         outcome,
		Duration:        duration,
		Err:             err,
	})
}

func (e *CatalogEngine) ensurePluginSynced(ctx context.Context, targetRev int64) error {
	if e.recallOpts == nil || e.recallOpts.Plugin == nil || e.recallOpts.Plugin.Mode() != recall.ModeIndexed {
		return nil
	}
	indexer, ok := e.recallOpts.Plugin.(recall.Indexer)
	if !ok {
		return nil
	}

	e.pluginSyncMu.Lock()
	defer e.pluginSyncMu.Unlock()

	if e.pluginSyncedRev == targetRev {
		return nil
	}

	start := time.Now()
	var indexDelta recall.IndexDelta
	if e.pluginSyncedRev == 0 || targetRev < e.pluginSyncedRev {
		snapWM, docs, err := e.store.LoadCatalogSnapshot(ctx, e.tenantID, e.kbID)
		if err != nil {
			e.emitRecallEvent("sync_error", time.Since(start), err)
			return err
		}
		indexDelta = buildRecallIndexDeltaFull(e.tenantID, e.kbID, snapWM.CatalogRevision, docs)
	} else {
		delta, err := e.store.LoadCatalogDelta(ctx, e.tenantID, e.kbID, e.pluginSyncedRev)
		if err != nil {
			e.emitRecallEvent("sync_error", time.Since(start), err)
			return err
		}
		indexDelta = buildRecallIndexDelta(e.tenantID, e.kbID, e.pluginSyncedRev, delta)
	}

	if err := indexer.SyncDelta(ctx, indexDelta); err != nil {
		e.emitRecallEvent("sync_error", time.Since(start), err)
		return err
	}
	e.pluginSyncedRev = indexDelta.CatalogRevision
	e.emitRecallEvent("sync_ok", time.Since(start), nil)
	return nil
}

func buildRecallIndexDeltaFull(
	tenantID, kbID string,
	catalogRev int64,
	docs []controlstore.DocumentRecord,
) recall.IndexDelta {
	upserted := make([]recall.IndexedDocument, 0, len(docs))
	for _, doc := range docs {
		if doc.State != controlstore.DocumentStateActive {
			continue
		}
		upserted = append(upserted, toRecallIndexedDocument(doc))
	}
	return recall.IndexDelta{
		Version:          recall.ContractVersion,
		TenantID:         tenantID,
		KnowledgeBaseID:  kbID,
		PreviousRevision: 0,
		CatalogRevision:  catalogRev,
		FullReset:        true,
		UpsertedDocs:     upserted,
	}
}

func buildRecallIndexDelta(
	tenantID, kbID string,
	prevRev int64,
	delta controlstore.ChangelogDelta,
) recall.IndexDelta {
	upserted := make([]recall.IndexedDocument, 0, len(delta.UpsertedDocs))
	for _, doc := range delta.UpsertedDocs {
		if doc.State != controlstore.DocumentStateActive {
			continue
		}
		upserted = append(upserted, toRecallIndexedDocument(doc))
	}
	removed := make([]string, 0, len(delta.RemovedDocIDs))
	for _, id := range delta.RemovedDocIDs {
		removed = append(removed, string(id))
	}
	return recall.IndexDelta{
		Version:          recall.ContractVersion,
		TenantID:         tenantID,
		KnowledgeBaseID:  kbID,
		PreviousRevision: prevRev,
		CatalogRevision:  delta.Watermark.CatalogRevision,
		FullReset:        delta.FullReset,
		UpsertedDocs:     upserted,
		RemovedDocIDs:    removed,
	}
}

func toRecallIndexedDocument(doc controlstore.DocumentRecord) recall.IndexedDocument {
	chunks := make([]recall.IndexedChunk, len(doc.Chunks))
	for i, ch := range doc.Chunks {
		chunks[i] = recall.IndexedChunk{
			Ordinal:           ch.Ordinal,
			ChunkID:           string(ch.ChunkID),
			StatementEntityID: string(ch.StatementEntityID),
			HeadingPath:       ch.HeadingPath,
			ContentDigest:     string(ch.ChunkDigest),
			Text:              ch.Text,
		}
	}
	var fm map[string]string
	addFM := func(k, v string) {
		if strings.TrimSpace(v) == "" {
			return
		}
		if fm == nil {
			fm = make(map[string]string)
		}
		fm[k] = v
	}
	addFM("title", doc.Frontmatter.Title)
	if len(doc.Frontmatter.DependsOn) > 0 {
		addFM("depends_on", strings.Join(doc.Frontmatter.DependsOn, ","))
	}
	if len(doc.Frontmatter.DerivedFrom) > 0 {
		addFM("derived_from", strings.Join(doc.Frontmatter.DerivedFrom, ","))
	}
	if len(doc.Frontmatter.Supports) > 0 {
		addFM("supports", strings.Join(doc.Frontmatter.Supports, ","))
	}
	if len(doc.Frontmatter.RelatedTo) > 0 {
		addFM("related_to", strings.Join(doc.Frontmatter.RelatedTo, ","))
	}
	docTitle := strings.TrimSpace(doc.Title)
	if docTitle == "" {
		docTitle = doc.SourceKey
	}
	return recall.IndexedDocument{
		DocID:         string(doc.DocID),
		DocEntityID:   string(doc.DocEntityID),
		SourceKey:     doc.SourceKey,
		Title:         docTitle,
		ContentDigest: string(doc.ContentDigest),
		Frontmatter:   fm,
		Chunks:        chunks,
	}
}

func (e *CatalogEngine) scoreAllowedResources(
	ctx context.Context,
	snap *catalogIndexSnapshot,
	query string,
	pathPrefix string,
	limit int,
	allowedIDs []protocol.ResourceID,
	projVer, aclVer string,
) (map[protocol.ResourceID]float64, error) {
	if len(allowedIDs) == 0 {
		return nil, nil
	}

	// 1. Built-in pure-Go 4-stage BM25F+ (+ optional vector RRF).
	bm25Scores := scoreScopedBM25(query, allowedIDs, snap.tokenized, snap.postings, snap.baseResources, snap.textByID)
	builtinScores := bm25Scores

	if e.vectorScorer != nil {
		allowedHandles := make([]protocol.ResourceHandle, len(allowedIDs))
		scopedTexts := make(map[protocol.ResourceID]string, len(allowedIDs))
		for i, resID := range allowedIDs {
			allowedHandles[i] = snap.baseResources[resID].stamp(projVer, aclVer)
			if text, exists := snap.textByID[resID]; exists {
				scopedTexts[resID] = text
			}
		}
		var (
			vectorScores map[protocol.ResourceID]float64
			err          error
		)
		if bundleScorer, ok := e.vectorScorer.(BundleVectorScorer); ok && len(snap.embeddingsByDigest) > 0 {
			vectorScores, err = bundleScorer.ScoreWithPrecomputed(
				ctx, query, allowedHandles, scopedTexts, snap.embeddingsModel, snap.embeddingsByDigest,
			)
		} else {
			vectorScores, err = e.vectorScorer.Score(ctx, query, allowedHandles, scopedTexts)
		}
		if err != nil {
			if e.recallOpts == nil {
				return nil, fmt.Errorf("%w: vector scoring failed", primitive.ErrPrimitiveUnavailable)
			}
			// When a recall plugin is active, degrade built-in baseline to pure BM25F+.
		} else if len(vectorScores) > 0 {
			builtinScores = applyPerDocCrowding(allowedIDs, snap.baseResources, FuseRRF(bm25Scores, vectorScores, allowedIDs), postFusionDocCrowdingDecay)
		}
	}

	if e.recallOpts == nil || e.recallOpts.Plugin == nil {
		return applySourceStructureAdjustments(query, allowedIDs, snap.baseResources, builtinScores), nil
	}

	plugin := e.recallOpts.Plugin
	mode := plugin.Mode()

	allowedMap := make(map[protocol.ResourceID]baseResourceEntry, len(allowedIDs))
	for _, resID := range allowedIDs {
		allowedMap[resID] = snap.baseResources[resID]
	}

	var candidates []recall.CandidateInput
	switch mode {
	case recall.ModeStateless:
		poolSize := e.recallOpts.CandidatePoolSize
		if poolSize < limit {
			poolSize = limit
		}
		if len(allowedIDs) <= poolSize {
			candidates = make([]recall.CandidateInput, 0, len(allowedIDs))
			for _, resID := range allowedIDs {
				base := allowedMap[resID]
				candidates = append(candidates, recall.CandidateInput{
					ResourceID:    string(resID),
					DocID:         string(base.DocID),
					ResourceType:  string(base.Type),
					SourceKey:     base.SourceKey,
					Title:         base.Title,
					HeadingPath:   base.HeadingPath,
					ContentDigest: string(base.ContentDigest),
					Text:          snap.textByID[resID],
					LexicalScore:  builtinScores[resID],
				})
			}
		} else {
			type ranked struct {
				id    protocol.ResourceID
				score float64
			}
			pool := make([]ranked, 0, len(builtinScores))
			for _, resID := range allowedIDs {
				if sc := builtinScores[resID]; sc > 0 {
					pool = append(pool, ranked{id: resID, score: sc})
				}
			}
			sort.Slice(pool, func(i, j int) bool {
				if pool[i].score != pool[j].score {
					return pool[i].score > pool[j].score
				}
				return pool[i].id < pool[j].id
			})
			if len(pool) > poolSize {
				pool = pool[:poolSize]
			}
			candidates = make([]recall.CandidateInput, 0, len(pool))
			for _, item := range pool {
				base := allowedMap[item.id]
				candidates = append(candidates, recall.CandidateInput{
					ResourceID:    string(item.id),
					DocID:         string(base.DocID),
					ResourceType:  string(base.Type),
					SourceKey:     base.SourceKey,
					Title:         base.Title,
					HeadingPath:   base.HeadingPath,
					ContentDigest: string(base.ContentDigest),
					Text:          snap.textByID[item.id],
					LexicalScore:  item.score,
				})
			}
		}
		if len(candidates) == 0 {
			// Large KB with zero lexical baseline hits under stateless mode: skip empty RPC.
			return applySourceStructureAdjustments(query, allowedIDs, snap.baseResources, nil), nil
		}

	case recall.ModeIndexed:
		syncStart := time.Now()
		if err := e.ensurePluginSynced(ctx, snap.watermark.CatalogRevision); err != nil {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("%w: %v", primitive.ErrPrimitiveUnavailable, ctx.Err())
			}
			e.emitRecallEvent("fallback", time.Since(syncStart), err)
			return applySourceStructureAdjustments(query, allowedIDs, snap.baseResources, builtinScores), nil
		}
		candidates = make([]recall.CandidateInput, 0, len(allowedIDs))
		for _, resID := range allowedIDs {
			base := allowedMap[resID]
			candidates = append(candidates, recall.CandidateInput{
				ResourceID:    string(resID),
				DocID:         string(base.DocID),
				ResourceType:  string(base.Type),
				SourceKey:     base.SourceKey,
				ContentDigest: string(base.ContentDigest),
				LexicalScore:  builtinScores[resID],
			})
		}
	}

	req := recall.RecallRequest{
		Version:         recall.ContractVersion,
		Mode:            mode,
		TenantID:        e.tenantID,
		KnowledgeBaseID: e.kbID,
		CatalogRevision: snap.watermark.CatalogRevision,
		Query:           query,
		PathPrefix:      pathPrefix,
		Limit:           limit,
		Candidates:      candidates,
	}

	callStart := time.Now()
	resp, err := plugin.Recall(ctx, req)
	callDur := time.Since(callStart)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%w: %v", primitive.ErrPrimitiveUnavailable, ctx.Err())
		}
		e.emitRecallEvent("fallback", callDur, err)
		return applySourceStructureAdjustments(query, allowedIDs, snap.baseResources, builtinScores), nil
	}

	pluginScores, valErr := validateAndNormalizePluginScores(resp.Candidates, allowedMap)
	if valErr != nil {
		e.emitRecallEvent("fallback", callDur, valErr)
		return applySourceStructureAdjustments(query, allowedIDs, snap.baseResources, builtinScores), nil
	}
	e.emitRecallEvent("ok", callDur, nil)

	var finalScores map[protocol.ResourceID]float64
	switch e.recallOpts.Policy {
	case recall.PolicyFuseRRF:
		finalScores = FuseRRF(builtinScores, pluginScores, allowedIDs)
	default:
		finalScores = pluginScores
	}
	finalScores = applyPerDocCrowding(allowedIDs, snap.baseResources, finalScores, postFusionDocCrowdingDecay)
	return applySourceStructureAdjustments(query, allowedIDs, snap.baseResources, finalScores), nil
}

func validateAndNormalizePluginScores(
	returned []recall.ScoredCandidate,
	allowedMap map[protocol.ResourceID]baseResourceEntry,
) (map[protocol.ResourceID]float64, error) {
	if len(returned) == 0 {
		return nil, nil
	}
	scores := make(map[protocol.ResourceID]float64, len(returned))
	maxScore := 0.0
	for _, item := range returned {
		if math.IsNaN(item.Score) || math.IsInf(item.Score, 0) {
			return nil, fmt.Errorf("%w: non-finite score", recall.ErrInvalidResponse)
		}
		if item.Score <= 0 {
			continue
		}
		resID := protocol.ResourceID(item.ResourceID)
		base, allowed := allowedMap[resID]
		if !allowed {
			continue
		}
		if item.ContentDigest != "" && item.ContentDigest != string(base.ContentDigest) {
			continue
		}
		if existing, exists := scores[resID]; !exists || item.Score > existing {
			scores[resID] = item.Score
			if item.Score > maxScore {
				maxScore = item.Score
			}
		}
	}
	if len(scores) == 0 {
		return nil, nil
	}
	if maxScore > 1.0 {
		for id, sc := range scores {
			scores[id] = sc / maxScore
		}
	}
	return scores, nil
}
