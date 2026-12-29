package hybrid

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zzqDeco/knote/internal/controlstore"
	"github.com/zzqDeco/knote/internal/knowledge/primitive"
	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/pkg/recall"
)

func testRecallAuth(scope controlstore.Scope, wm controlstore.Watermark) protocol.AuthorizationContext {
	return protocol.AuthorizationContext{
		Version:              protocol.SecurityContractVersion,
		TenantID:             scope.TenantID,
		KnowledgeBaseID:      scope.KnowledgeBaseID,
		PrincipalID:          "alice",
		SessionID:            "sess-recall",
		RequestID:            "req-recall-1",
		AuthorizationModelID: "01GAHCE4YVKPQEKZQHT2R89MQV",
		IdentityWatermark:    "id-recall",
		ACLWatermark:         wm.ACLWatermark(),
		Consistency:          protocol.ConsistencyHigherConsistency,
	}
}

func TestBM25FConversationalCJKCamelCaseSlugAndCorroboration(t *testing.T) {
	ctx := context.Background()
	cs := controlstore.NewMemoryStore()
	scope := controlstore.Scope{TenantID: "tenant-bm25f", KnowledgeBaseID: "KnoteKB", OrganizationID: "acme"}
	if _, err := cs.EnsureKnowledgeBase(ctx, scope); err != nil {
		t.Fatal(err)
	}
	engine, err := NewCatalogEngine(CatalogOptions{
		Store:           cs,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}

	upsert := func(p, body string) controlstore.MutationResult {
		t.Helper()
		res, err := cs.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
			Scope:         scope,
			Path:          p,
			RawMarkdown:   body,
			ContentDigest: protocol.NewContentDigest(body),
			UpdatedBy:     "alice",
		})
		if err != nil {
			t.Fatalf("upsert %s: %v", p, err)
		}
		return res
	}

	// 1. Conversational Chinese cold-start doc (no literal word "冷启动" in the long paraphrase query).
	coldStartRes := upsert("blog/cold-start-recsys.md",
		"# 推荐系统新用户与新物品推荐\n\n"+
			"当缺少历史交互数据时，可以基于内容特征、元学习与图神经网络完成新用户和新物品推荐。\n")

	// 2. Chinese-titled paper whose English model name lives in the filename slug + CamelCase body.
	compoRes := upsert("papers/2023-componerf.md",
		"# 多物体 3D 场景组合生成\n\n"+
			"本文提出 CompoNeRF 框架用于可控的多物体 3D 场景编辑。\n")
	upsert("papers/blended-nerf.md",
		"# 局部场景编辑方法\n\n"+
			"在多物体 3D 场景生成与场景生成优化中，场景生成质量受限于局部遮挡与多物体 3D 场景生成一致性。\n")

	// 3. Multi-chunk corroboration: 3-section deep article vs 1-section casual mention.
	deepRLRes := upsert("notes/deep-rl.md",
		"# 强化学习策略优化\n\n"+
			"## 奖励函数设计\n\n强化学习中的奖励设计与策略梯度收敛密切相关。\n\n"+
			"## 策略梯度更新\n\n采用近端策略梯度方法稳定强化学习训练过程。\n\n"+
			"## 探索与利用\n\n奖励设计配合熵正则能够改善策略梯度探索效率。\n")
	upsert("notes/casual-rl.md",
		"# 工程杂记\n\n"+
			"强化学习奖励设计策略梯度强化学习奖励设计策略梯度一次随手提及。\n")

	// 4. Incidental tech words for adversarial out-of-domain checks.
	lastRes := upsert("blog/agent-rl.md",
		"# AgentRL 智能体强化学习\n\n"+
			"采样温度与时间步阈值可调节探索率，计算机系统表面特征采用异步采样提高吞吐。\n")

	auth := testRecallAuth(scope, lastRes.Watermark)
	disc, err := engine.Discover(ctx, primitive.DiscoverRequest{
		Authorization: auth,
		ResourceTypes: []protocol.ResourceType{protocol.ResourceEntity},
		Limit:         primitive.MaxPrimitiveItems,
	})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	allowedAuthz := make(map[string]struct{}, len(disc.Resources))
	for _, h := range disc.Resources {
		allowedAuthz[h.AuthorizationID] = struct{}{}
	}

	runBoth := func(query string) []primitive.CandidateHandle {
		t.Helper()
		leg, err := engine.Retrieve(ctx, primitive.RetrieveRequest{
			Authorization:    auth,
			Query:            query,
			AllowedResources: disc.Resources,
			Limit:            10,
		})
		if err != nil {
			t.Fatalf("Retrieve(%q): %v", query, err)
		}
		pre, err := engine.RetrievePreAuthorized(ctx, primitive.PreAuthorizedRetrieveRequest{
			Authorization:   auth,
			ResourceTypes:   []protocol.ResourceType{protocol.ResourceEntity},
			AllowedAuthzIDs: allowedAuthz,
			Query:           query,
			Limit:           10,
		})
		if err != nil {
			t.Fatalf("RetrievePreAuthorized(%q): %v", query, err)
		}
		if len(leg.Candidates) != len(pre.Candidates) {
			t.Fatalf("parity count mismatch for %q: %d vs %d", query, len(leg.Candidates), len(pre.Candidates))
		}
		for i := range leg.Candidates {
			if leg.Candidates[i].Resource.ResourceID != pre.Candidates[i].Resource.ResourceID ||
				math.Abs(leg.Candidates[i].Score-pre.Candidates[i].Score) > 1e-12 {
				t.Fatalf("parity mismatch at %d for %q: %+v vs %+v", i, query, leg.Candidates[i], pre.Candidates[i])
			}
		}
		return leg.Candidates
	}

	// A. Conversational long Chinese paraphrase (particle bigrams must not dilute coverage!).
	convHits := runBoth("如何在没有历史交互数据时做新用户或新物品推荐")
	if len(convHits) == 0 {
		t.Fatalf("expected conversational Chinese cold-start query to recall blog/cold-start-recsys.md")
	}
	if topID := convHits[0].Resource.ResourceID; topID != coldStartRes.Document.DocEntityID && topID != coldStartRes.Document.Chunks[0].StatementEntityID {
		t.Fatalf("conversational query top = %s, want cold-start doc", topID)
	}

	// B. Out-of-domain queries (Chinese & English) & pure stop-phrase queries MUST return 0 candidates.
	for _, ood := range []string{
		"法式牛角可颂面包黄油起酥工艺",
		"法式牛角可颂面包黄油起酥烘焙温度与发酵时间",
		"量子计算机超导量子比特表面码纠错阈值",
		"是如何做的",
		"how to bake french croissants with butter",
		"how to bake french croissants with temperature threshold",
		"how to do it with this and that",
	} {
		if hits := runBoth(ood); len(hits) != 0 {
			t.Fatalf("expected 0 hits for out-of-domain/stop query %q, got %+v", ood, hits)
		}
	}

	// C. BM25F filename slug + CamelCase: "CompoNeRF 多物体 3D 场景生成" ranks componerf Top-1.
	compoHits := runBoth("CompoNeRF 多物体 3D 场景生成")
	if len(compoHits) == 0 {
		t.Fatalf("expected hits for CompoNeRF query")
	}
	if topID := compoHits[0].Resource.ResourceID; topID != compoRes.Document.DocEntityID && topID != compoRes.Document.Chunks[0].StatementEntityID {
		t.Fatalf("CompoNeRF query top = %s, want papers/2023-componerf.md", topID)
	}

	// D. CamelCase sub-tokenization: querying "NeRF" recalls CompoNeRF via derived sub-token "nerf".
	nerfHits := runBoth("NeRF")
	foundCompo := false
	for _, c := range nerfHits {
		if c.Resource.ResourceID == compoRes.Document.DocEntityID || c.Resource.ResourceID == compoRes.Document.Chunks[0].StatementEntityID {
			foundCompo = true
			break
		}
	}
	if !foundCompo {
		t.Fatalf("expected query \"NeRF\" to recall CompoNeRF via CamelCase sub-token, got %+v", nerfHits)
	}

	// E. Multi-chunk corroboration: 3-section deep-rl.md outranks 1-section casual-rl.md.
	rlHits := runBoth("强化学习 奖励设计 策略梯度")
	if len(rlHits) == 0 {
		t.Fatalf("expected hits for multi-chunk RL query")
	}
	deepIDs := map[protocol.ResourceID]bool{deepRLRes.Document.DocEntityID: true}
	for _, ch := range deepRLRes.Document.Chunks {
		deepIDs[ch.StatementEntityID] = true
	}
	if !deepIDs[rlHits[0].Resource.ResourceID] {
		t.Fatalf("expected 3-section deep-rl.md to rank Top-1 via corroboration, got %s", rlHits[0].Resource.ResourceID)
	}
}

func TestSearchKernelDocIDFAnchorSoftANDNoClampTieAndCrowdingDiversity(t *testing.T) {
	ctx := context.Background()
	cs := controlstore.NewMemoryStore()
	scope := controlstore.Scope{TenantID: "tenant-kernel", KnowledgeBaseID: "KnoteKB", OrganizationID: "acme"}
	if _, err := cs.EnsureKnowledgeBase(ctx, scope); err != nil {
		t.Fatal(err)
	}
	engine, err := NewCatalogEngine(CatalogOptions{
		Store:           cs,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
	})
	if err != nil {
		t.Fatal(err)
	}

	upsert := func(p, body string) controlstore.MutationResult {
		t.Helper()
		res, err := cs.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
			Scope:         scope,
			Path:          p,
			RawMarkdown:   body,
			ContentDigest: protocol.NewContentDigest(body),
			UpdatedBy:     "alice",
		})
		if err != nil {
			t.Fatalf("upsert %s: %v", p, err)
		}
		return res
	}

	// Build a 25-chunk CompoNeRF paper (repeating CompoNeRF across 20 chunks — previously
	// self-diluted under chunk-DF!) vs a 10-chunk CasLayout paper repeating "多物体 3D 场景生成"
	// across 6 chunks (plus 6 other background papers so allowedDocCount >= 8 for Doc-IDF).
	var compoBuf strings.Builder
	compoBuf.WriteString("# CompoNeRF 论文精读：文本引导多物体组合 NeRF 与 3D 布局\n\n")
	for i := 1; i <= 20; i++ {
		compoBuf.WriteString("## CompoNeRF 章节 " + string(rune('A'+(i-1)%20)) + "\n\n")
		compoBuf.WriteString("CompoNeRF 采用局部神经辐射场实现可控的多物体 3D 场景生成与布局编辑，how to render with temperature threshold.\n\n")
	}
	compoRes := upsert("papers/componerf.md", compoBuf.String())

	var casBuf strings.Builder
	casBuf.WriteString("# CasLayout 论文精读：级联 3D 布局扩散与室内场景生成\n\n")
	for i := 1; i <= 8; i++ {
		casBuf.WriteString("## 场景生成模块 " + string(rune('A'+(i-1)%8)) + "\n\n")
		casBuf.WriteString("多物体 3D 场景生成在室内 3D 场景生成中采用级联扩散模型优化多物体 3D 场景生成布局。\n\n")
	}
	upsert("papers/caslayout.md", casBuf.String())

	// 3 multi-chunk RL articles to test Per-Document Crowding Diversity in Top-3.
	var rlDocIDs = make(map[protocol.ResourceID]bool)
	for _, spec := range []struct{ path, title, body string }{
		{"blog/rl-agent-1.md", "AgentRL 全异步强化学习训练", "## 异步 Rollout\n\n强化学习 Agent 训练架构。\n\n## 策略更新\n\n强化学习 Agent 训练吞吐优化。\n\n## 奖励建模\n\n强化学习 Agent 训练稳定性。\n"},
		{"blog/rl-agent-2.md", "长期收益强化学习与 Agentic RL", "## 时间信用分配\n\n强化学习 Agent 训练中的长周期奖励。\n\n## 工具调用\n\n强化学习 Agent 训练轨迹评估。\n"},
		{"blog/rl-agent-3.md", "LLM Agent 强化学习微调实践", "## 环境交互\n\n强化学习 Agent 训练环境搭建。\n\n## 采样优化\n\n强化学习 Agent 训练策略梯度。\n"},
	} {
		r := upsert(spec.path, "# "+spec.title+"\n\n"+spec.body)
		rlDocIDs[r.Document.DocID] = true
	}

	// 3 additional domain docs to establish realistic corpus Doc-IDF.
	upsert("blog/vespa.md", "# Vespa 向量检索与混合排序\n\nVespa 支持 BM25 与 HNSW 混合排序。\n")
	upsert("blog/hstu.md", "# Generative Recommenders HSTU\n\nHSTU 序列推荐模型架构。\n")
	lastRes := upsert("blog/youtube-dnn.md", "# YouTube DNN 推荐系统\n\n双阶段召回排序与候选生成。\n")

	auth := testRecallAuth(scope, lastRes.Watermark)
	disc, err := engine.Discover(ctx, primitive.DiscoverRequest{
		Authorization: auth,
		ResourceTypes: []protocol.ResourceType{protocol.ResourceEntity},
		Limit:         primitive.MaxPrimitiveItems,
	})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	allowedAuthz := make(map[string]struct{}, len(disc.Resources))
	for _, h := range disc.Resources {
		allowedAuthz[h.AuthorizationID] = struct{}{}
	}

	// 1. Anchor Soft-AND + Doc-IDF + unbounded raw corroboration:
	//    "CompoNeRF 多物体 3D 场景生成" MUST rank CompoNeRF Top-1 strictly above CasLayout (no 1.0 tie!).
	compoHits, err := engine.RetrievePreAuthorized(ctx, primitive.PreAuthorizedRetrieveRequest{
		Authorization:   auth,
		ResourceTypes:   []protocol.ResourceType{protocol.ResourceEntity},
		AllowedAuthzIDs: allowedAuthz,
		Query:           "CompoNeRF 多物体 3D 场景生成",
		Limit:           5,
	})
	if err != nil || len(compoHits.Candidates) < 2 {
		t.Fatalf("CompoNeRF query: (%+v, %v)", compoHits, err)
	}
	compoEnts := map[protocol.ResourceID]bool{compoRes.Document.DocEntityID: true}
	for _, ch := range compoRes.Document.Chunks {
		compoEnts[ch.StatementEntityID] = true
	}
	if !compoEnts[compoHits.Candidates[0].Resource.ResourceID] {
		t.Fatalf("expected CompoNeRF Top-1 on \"CompoNeRF 多物体 3D 场景生成\", got %+v", compoHits.Candidates)
	}
	if compoHits.Candidates[0].Score >= 1.0 {
		t.Fatalf("expected strictly monotonic score < 1.0 (no ceiling tie), got %v", compoHits.Candidates[0].Score)
	}

	// 2. Per-Document Crowding Diversity: Top-3 on "强化学习 Agent 训练" must cover 3 distinct RL documents!
	rlHits, err := engine.RetrievePreAuthorized(ctx, primitive.PreAuthorizedRetrieveRequest{
		Authorization:   auth,
		ResourceTypes:   []protocol.ResourceType{protocol.ResourceEntity},
		AllowedAuthzIDs: allowedAuthz,
		Query:           "强化学习 Agent 训练",
		Limit:           5,
	})
	if err != nil || len(rlHits.Candidates) < 3 {
		t.Fatalf("RL diversity query: (%+v, %v)", rlHits, err)
	}
	snap, err := engine.syncSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	top3Docs := make(map[protocol.ResourceID]bool)
	for _, c := range rlHits.Candidates[:3] {
		top3Docs[snap.baseResources[c.Resource.ResourceID].DocID] = true
	}
	if len(top3Docs) < 3 {
		t.Fatalf("expected Top-3 candidates to span 3 distinct documents via crowding decay, got %d unique docs: %+v", len(top3Docs), rlHits.Candidates[:3])
	}

	// 3. English out-of-domain queries with stopwords & tech words ("how", "with", "temperature", "threshold") MUST return 0 hits!
	for _, enOOD := range []string{
		"how to bake french croissants with butter",
		"how to bake french croissants at high temperature threshold",
		"how to do it with this and that",
	} {
		oodRes, err := engine.RetrievePreAuthorized(ctx, primitive.PreAuthorizedRetrieveRequest{
			Authorization:   auth,
			ResourceTypes:   []protocol.ResourceType{protocol.ResourceEntity},
			AllowedAuthzIDs: allowedAuthz,
			Query:           enOOD,
			Limit:           5,
		})
		if err != nil {
			t.Fatalf("OOD query %q error: %v", enOOD, err)
		}
		if len(oodRes.Candidates) != 0 {
			t.Fatalf("expected 0 hits for English OOD %q, got %+v", enOOD, oodRes.Candidates)
		}
	}
}

type fixedTestEmbedder struct{}

func (fixedTestEmbedder) Embed(_ context.Context, texts []string) ([][]float64, error) {
	out := make([][]float64, len(texts))
	for i, text := range texts {
		if strings.Contains(text, "exact-match") {
			out[i] = []float64{1, 0, 0}
		} else {
			// Cosine similarity with [1, 0, 0] is ~0.196 (< 0.30).
			out[i] = []float64{0.2, 1.0, 0}
		}
	}
	return out, nil
}

func TestEmbeddingVectorScorerMinSimilarityFloor(t *testing.T) {
	scorer, err := NewEmbeddingVectorScorer(fixedTestEmbedder{})
	if err != nil {
		t.Fatal(err)
	}
	if err := scorer.SetMinSimilarity(1.0); err == nil {
		t.Fatal("expected minSimilarity=1.0 to fail")
	}
	if err := scorer.SetMinSimilarity(-0.1); err == nil {
		t.Fatal("expected negative minSimilarity to fail")
	}
	if err := scorer.SetMinSimilarity(0.30); err != nil {
		t.Fatalf("SetMinSimilarity(0.30): %v", err)
	}

	hMatch := protocol.ResourceHandle{ResourceID: "res_match", AuthorizationResourceID: "res_match"}
	hNoise := protocol.ResourceHandle{ResourceID: "res_noise", AuthorizationResourceID: "res_noise"}
	scores, err := scorer.Score(context.Background(), "exact-match query", []protocol.ResourceHandle{hMatch, hNoise}, map[protocol.ResourceID]string{
		"res_match": "exact-match content",
		"res_noise": "unrelated baking noise",
	})
	if err != nil {
		t.Fatalf("Score: %v", err)
	}
	if scores["res_match"] < 0.99 {
		t.Fatalf("expected res_match score ~1.0, got %+v", scores)
	}
	if _, leaked := scores["res_noise"]; leaked {
		t.Fatalf("expected res_noise below 0.30 minSimilarity to be filtered out, got %+v", scores)
	}
}

func TestCatalogEngineStatelessHTTPPluginSecurityFallbackAndFuseRRF(t *testing.T) {
	ctx := context.Background()
	cs := controlstore.NewMemoryStore()
	scope := controlstore.Scope{TenantID: "tenant-plugin", KnowledgeBaseID: "KnoteKB", OrganizationID: "acme"}
	if _, err := cs.EnsureKnowledgeBase(ctx, scope); err != nil {
		t.Fatal(err)
	}

	cnRes, err := cs.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
		Scope:         scope,
		Path:          "blog/cold-start.md",
		RawMarkdown:   "# 推荐系统冷启动\n\n当新用户缺少历史交互数据时采用内容特征召回。\n",
		ContentDigest: protocol.NewContentDigest("# 推荐系统冷启动\n\n当新用户缺少历史交互数据时采用内容特征召回。\n"),
		UpdatedBy:     "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	secretRes, err := cs.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
		Scope:         scope,
		Path:          "hr/secret.md",
		RawMarkdown:   "# Executive Compensation\n\nConfidential payroll ledger.\n",
		ContentDigest: protocol.NewContentDigest("# Executive Compensation\n\nConfidential payroll ledger.\n"),
		UpdatedBy:     "carol",
	})
	if err != nil {
		t.Fatal(err)
	}

	var mode atomic.Int32 // 0=ok cross-lingual + malicious escalation attempt, 1=500 error, 2=sleep timeout, 3=empty
	var sawSecretInRequest atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req recall.RecallRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		for _, c := range req.Candidates {
			if c.ResourceID == string(secretRes.Document.DocEntityID) || c.ResourceID == string(secretRes.Document.Chunks[0].StatementEntityID) {
				sawSecretInRequest.Store(true)
			}
		}
		switch mode.Load() {
		case 1:
			http.Error(w, "plugin exploded", http.StatusInternalServerError)
			return
		case 2:
			select {
			case <-time.After(300 * time.Millisecond):
			case <-r.Context().Done():
			}
			return
		case 3:
			_ = json.NewEncoder(w).Encode(recall.RecallResponse{Version: recall.ContractVersion})
			return
		}

		// Return authorized Chinese entity with >1.0 logit score, PLUS attempt to inject
		// unauthorized secret entity, unknown resource, and stale digest!
		_ = json.NewEncoder(w).Encode(recall.RecallResponse{
			Version: recall.ContractVersion,
			Candidates: []recall.ScoredCandidate{
				{ResourceID: string(secretRes.Document.DocEntityID), Score: 99.0},
				{ResourceID: "res_unknown_bogus", Score: 50.0},
				{ResourceID: string(cnRes.Document.Chunks[0].StatementEntityID), Score: 40.0, ContentDigest: "sha256:stale"},
				{ResourceID: string(cnRes.Document.DocEntityID), Score: 15.0, ContentDigest: string(protocol.NewContentDigest("推荐系统冷启动"))},
			},
		})
	}))
	defer srv.Close()

	httpPlugin, err := recall.NewHTTPPlugin(recall.HTTPConfig{
		Name:     "semantic-test",
		Endpoint: srv.URL,
		Mode:     recall.ModeStateless,
		Timeout:  80 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	var (
		eventsMu sync.Mutex
		events   []RecallPluginEvent
	)
	recordEv := func(ev RecallPluginEvent) {
		eventsMu.Lock()
		events = append(events, ev)
		eventsMu.Unlock()
	}

	engine, err := NewCatalogEngine(CatalogOptions{
		Store:           cs,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
		RecallPlugin: &RecallPluginOptions{
			Plugin:            httpPlugin,
			Policy:            recall.PolicyFallback,
			CandidatePoolSize: 64,
			Observer:          recordEv,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	auth := testRecallAuth(scope, secretRes.Watermark)
	allowedAuthz := map[string]struct{}{
		"entity:" + string(cnRes.Document.DocEntityID):                 {},
		"entity:" + string(cnRes.Document.Chunks[0].StatementEntityID): {},
	}

	// 1. Cross-lingual English query recalls Chinese doc via stateless HTTP plugin;
	//    unauthorized, unknown, and stale-digest candidates are strictly dropped; score normalized to <= 1.0!
	res, err := engine.RetrievePreAuthorized(ctx, primitive.PreAuthorizedRetrieveRequest{
		Authorization:   auth,
		ResourceTypes:   []protocol.ResourceType{protocol.ResourceEntity},
		AllowedAuthzIDs: allowedAuthz,
		Query:           "cold start recommendation without historical interactions",
		Limit:           5,
	})
	if err != nil {
		t.Fatalf("RetrievePreAuthorized stateless plugin: %v", err)
	}
	if sawSecretInRequest.Load() {
		t.Fatalf("unauthorized hr/secret.md leaked into plugin RecallRequest!")
	}
	if len(res.Candidates) != 1 || res.Candidates[0].Resource.ResourceID != cnRes.Document.DocEntityID {
		t.Fatalf("expected only validated authorized doc entity, got %+v", res.Candidates)
	}
	if res.Candidates[0].Score <= 0 || res.Candidates[0].Score > 1.0 {
		t.Fatalf("normalized score out of (0,1]: %v", res.Candidates[0].Score)
	}

	// 2. Plugin HTTP 500 -> automatic fallback to built-in pure-Go BM25F!
	mode.Store(1)
	res500, err := engine.RetrievePreAuthorized(ctx, primitive.PreAuthorizedRetrieveRequest{
		Authorization:   auth,
		ResourceTypes:   []protocol.ResourceType{protocol.ResourceEntity},
		AllowedAuthzIDs: allowedAuthz,
		Query:           "推荐系统冷启动",
		Limit:           5,
	})
	if err != nil {
		t.Fatalf("expected fallback on HTTP 500, got error: %v", err)
	}
	if len(res500.Candidates) == 0 {
		t.Fatalf("expected built-in BM25F fallback candidates on HTTP 500")
	}

	// 3. Plugin timeout -> automatic fallback to built-in pure-Go BM25F!
	mode.Store(2)
	resTimeout, err := engine.RetrievePreAuthorized(ctx, primitive.PreAuthorizedRetrieveRequest{
		Authorization:   auth,
		ResourceTypes:   []protocol.ResourceType{protocol.ResourceEntity},
		AllowedAuthzIDs: allowedAuthz,
		Query:           "推荐系统冷启动",
		Limit:           5,
	})
	if err != nil || len(resTimeout.Candidates) == 0 {
		t.Fatalf("expected built-in BM25F fallback on plugin timeout, got (%+v, %v)", resTimeout, err)
	}

	// 4. Caller context cancellation MUST propagate error (never silently masked as fallback).
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := engine.RetrievePreAuthorized(canceledCtx, primitive.PreAuthorizedRetrieveRequest{
		Authorization:   auth,
		ResourceTypes:   []protocol.ResourceType{protocol.ResourceEntity},
		AllowedAuthzIDs: allowedAuthz,
		Query:           "推荐系统冷启动",
		Limit:           5,
	}); !errors.Is(err, primitive.ErrPrimitiveUnavailable) && !errors.Is(err, context.Canceled) {
		t.Fatalf("expected error on canceled caller context, got %v", err)
	}

	// Verify observer recorded "ok" + 2 "fallback" outcomes.
	eventsMu.Lock()
	var okCnt, fbCnt int
	for _, ev := range events {
		switch ev.Outcome {
		case "ok":
			okCnt++
		case "fallback":
			fbCnt++
		}
	}
	eventsMu.Unlock()
	if okCnt != 1 || fbCnt != 2 {
		t.Fatalf("observer counts ok=%d fallback=%d, want ok=1 fallback=2", okCnt, fbCnt)
	}

	// 5. PolicyFuseRRF combines BM25F + plugin scores and preserves 0 hits on OOD when both return empty.
	fuseEngine, err := NewCatalogEngine(CatalogOptions{
		Store:           cs,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
		RecallPlugin: &RecallPluginOptions{
			Plugin: httpPlugin,
			Policy: recall.PolicyFuseRRF,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mode.Store(0)
	fusedHits, err := fuseEngine.RetrievePreAuthorized(ctx, primitive.PreAuthorizedRetrieveRequest{
		Authorization:   auth,
		ResourceTypes:   []protocol.ResourceType{protocol.ResourceEntity},
		AllowedAuthzIDs: allowedAuthz,
		Query:           "推荐系统冷启动",
		Limit:           5,
	})
	if err != nil || len(fusedHits.Candidates) == 0 || fusedHits.Candidates[0].Resource.ResourceID != cnRes.Document.DocEntityID {
		t.Fatalf("expected fused top candidate to be DocEntityID (agreed by BM25F+plugin), got (%+v, %v)", fusedHits, err)
	}
	mode.Store(3)
	oodHits, err := fuseEngine.RetrievePreAuthorized(ctx, primitive.PreAuthorizedRetrieveRequest{
		Authorization:   auth,
		ResourceTypes:   []protocol.ResourceType{protocol.ResourceEntity},
		AllowedAuthzIDs: allowedAuthz,
		Query:           "法式牛角可颂面包黄油起酥工艺",
		Limit:           5,
	})
	if err != nil || len(oodHits.Candidates) != 0 {
		t.Fatalf("expected 0 hits under PolicyFuseRRF when both BM25F and plugin return empty, got (%+v, %v)", oodHits, err)
	}
}

func TestCatalogEngineIndexedHTTPPluginIncrementalDeltaSyncAndRecovery(t *testing.T) {
	ctx := context.Background()
	cs := controlstore.NewMemoryStore()
	scope := controlstore.Scope{TenantID: "tenant-idx", KnowledgeBaseID: "KnoteKB", OrganizationID: "acme"}
	if _, err := cs.EnsureKnowledgeBase(ctx, scope); err != nil {
		t.Fatal(err)
	}

	resA, err := cs.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
		Scope:         scope,
		Path:          "eng/doc-a.md",
		RawMarkdown:   "# Alpha Architecture\n\nAlpha service handles ledger replication.\n",
		ContentDigest: protocol.NewContentDigest("# Alpha Architecture\n\nAlpha service handles ledger replication.\n"),
		UpdatedBy:     "alice",
	})
	if err != nil {
		t.Fatal(err)
	}

	var (
		mu             sync.Mutex
		failIndex      atomic.Bool
		deltas         []recall.IndexDelta
		indexedByResID = make(map[string]string)
		sawNonEmptyTxt atomic.Bool
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/index", func(w http.ResponseWriter, r *http.Request) {
		if failIndex.Load() {
			http.Error(w, "sync unavailable", http.StatusServiceUnavailable)
			return
		}
		var d recall.IndexDelta
		if err := json.NewDecoder(r.Body).Decode(&d); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		deltas = append(deltas, d)
		if d.FullReset {
			indexedByResID = make(map[string]string)
		}
		for _, remDocID := range d.RemovedDocIDs {
			for k := range indexedByResID {
				if strings.HasPrefix(k, remDocID+"|") {
					delete(indexedByResID, k)
				}
			}
		}
		for _, doc := range d.UpsertedDocs {
			indexedByResID[doc.DocID+"|"+doc.DocEntityID] = doc.Title
			for _, ch := range doc.Chunks {
				indexedByResID[doc.DocID+"|"+ch.StatementEntityID] = ch.Text
			}
		}
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/recall", func(w http.ResponseWriter, r *http.Request) {
		var req recall.RecallRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		var out []recall.ScoredCandidate
		for _, c := range req.Candidates {
			if c.Text != "" {
				sawNonEmptyTxt.Store(true)
			}
			key := c.DocID + "|" + c.ResourceID
			if txt, ok := indexedByResID[key]; ok && strings.Contains(strings.ToLower(txt), strings.ToLower(req.Query)) {
				out = append(out, recall.ScoredCandidate{ResourceID: c.ResourceID, Score: 0.9})
			}
		}
		_ = json.NewEncoder(w).Encode(recall.RecallResponse{Version: recall.ContractVersion, Candidates: out})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	plugin, err := recall.NewHTTPPlugin(recall.HTTPConfig{
		Name:     "indexed-test",
		Endpoint: srv.URL,
		Mode:     recall.ModeIndexed,
		Timeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := NewCatalogEngine(CatalogOptions{
		Store:           cs,
		TenantID:        scope.TenantID,
		KnowledgeBaseID: scope.KnowledgeBaseID,
		RecallPlugin: &RecallPluginOptions{
			Plugin: plugin,
			Policy: recall.PolicyFallback,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Initial query triggers FullReset=true sync once; second query at same rev sends 0 /index calls.
	auth1 := testRecallAuth(scope, resA.Watermark)
	allowed1 := map[string]struct{}{
		"entity:" + string(resA.Document.DocEntityID):                 {},
		"entity:" + string(resA.Document.Chunks[0].StatementEntityID): {},
	}
	r1, err := engine.RetrievePreAuthorized(ctx, primitive.PreAuthorizedRetrieveRequest{
		Authorization: auth1, ResourceTypes: []protocol.ResourceType{protocol.ResourceEntity},
		AllowedAuthzIDs: allowed1, Query: "replication", Limit: 5,
	})
	if err != nil || len(r1.Candidates) != 1 {
		t.Fatalf("first indexed query: (%+v, %v)", r1, err)
	}
	if sawNonEmptyTxt.Load() {
		t.Fatalf("ModeIndexed /recall request must not carry chunk text")
	}
	if _, err := engine.RetrievePreAuthorized(ctx, primitive.PreAuthorizedRetrieveRequest{
		Authorization: auth1, ResourceTypes: []protocol.ResourceType{protocol.ResourceEntity},
		AllowedAuthzIDs: allowed1, Query: "replication", Limit: 5,
	}); err != nil {
		t.Fatalf("second indexed query: %v", err)
	}
	mu.Lock()
	if len(deltas) != 1 || !deltas[0].FullReset {
		t.Fatalf("expected exactly 1 FullReset delta, got %+v", deltas)
	}
	mu.Unlock()

	// 2. Add doc-b and delete doc-a; temporarily fail /index -> fallback succeeds without advancing watermark!
	resB, err := cs.UpsertDocument(ctx, controlstore.UpsertDocumentRequest{
		Scope:         scope,
		Path:          "eng/doc-b.md",
		RawMarkdown:   "# Beta Pipeline\n\nBeta streaming ingestion engine.\n",
		ContentDigest: protocol.NewContentDigest("# Beta Pipeline\n\nBeta streaming ingestion engine.\n"),
		UpdatedBy:     "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	resDel, err := cs.DeleteDocument(ctx, scope, "eng/doc-a.md", "", "alice")
	if err != nil {
		t.Fatal(err)
	}
	auth2 := testRecallAuth(scope, resDel.Watermark)
	allowed2 := map[string]struct{}{
		"entity:" + string(resB.Document.DocEntityID):                 {},
		"entity:" + string(resB.Document.Chunks[0].StatementEntityID): {},
	}

	failIndex.Store(true)
	fbRes, err := engine.RetrievePreAuthorized(ctx, primitive.PreAuthorizedRetrieveRequest{
		Authorization: auth2, ResourceTypes: []protocol.ResourceType{protocol.ResourceEntity},
		AllowedAuthzIDs: allowed2, Query: "streaming ingestion", Limit: 5,
	})
	if err != nil || len(fbRes.Candidates) == 0 {
		t.Fatalf("expected BM25F fallback while /index returns 503, got (%+v, %v)", fbRes, err)
	}

	// 3. Recover /index -> next query replays incremental delta (FullReset=false, UpsertedDocs=[doc-b], RemovedDocIDs=[doc-a]).
	failIndex.Store(false)
	recRes, err := engine.RetrievePreAuthorized(ctx, primitive.PreAuthorizedRetrieveRequest{
		Authorization: auth2, ResourceTypes: []protocol.ResourceType{protocol.ResourceEntity},
		AllowedAuthzIDs: allowed2, Query: "ingestion", Limit: 5,
	})
	if err != nil || len(recRes.Candidates) != 1 || recRes.Candidates[0].Resource.ResourceID != resB.Document.Chunks[0].StatementEntityID {
		t.Fatalf("expected recovered indexed plugin to find doc-b, got (%+v, %v)", recRes, err)
	}
	mu.Lock()
	if len(deltas) != 2 {
		t.Fatalf("expected 2 total sync deltas (full + incremental), got %d", len(deltas))
	}
	inc := deltas[1]
	if inc.FullReset || len(inc.UpsertedDocs) != 1 || inc.UpsertedDocs[0].DocID != string(resB.Document.DocID) ||
		len(inc.RemovedDocIDs) != 1 || inc.RemovedDocIDs[0] != string(resA.Document.DocID) {
		t.Fatalf("unexpected incremental delta after recovery: %+v", inc)
	}
	mu.Unlock()
}
