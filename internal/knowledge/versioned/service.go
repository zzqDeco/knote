package versioned

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/internal/repository"
)

type Mode string

const (
	ModeNative Mode = "native"
)

type Service interface {
	Build(ctx context.Context) (BuildResult, error)
	Query(ctx context.Context, question string) (Answer, error)
	Explain(ctx context.Context, question string) (Explanation, error)
	Eval(ctx context.Context) (repository.EvalReport, error)
	Diff(ctx context.Context, ref string) (string, error)
	Versions(ctx context.Context, limit int) ([]repository.Version, error)
	Commit(ctx context.Context, message string) (repository.CommitResult, error)
	Release(ctx context.Context, tag string) error
	Checkout(ctx context.Context, ref string, opts repository.CheckoutOptions) error
	Status(ctx context.Context) (repository.Status, error)
	Mode() Mode
}

// BuildEmbedder computes dense embeddings for canonical resource texts during
// offline bundle materialization.
type BuildEmbedder interface {
	Model() string
	Embed(ctx context.Context, texts []string) ([][]float64, error)
}

type Options struct {
	Workspace string
	Repo      repository.ProjectionWorkspace
	Versions  repository.Versions
	Mode      Mode
	Embedder  BuildEmbedder
}

type BuildResult struct {
	Manifest       protocol.ArtifactManifest       `json:"manifest"`
	BundleManifest protocol.ArtifactBundleManifest `json:"bundle_manifest"`
	Report         string                          `json:"report"`
	BuildData      map[string]any                  `json:"build_data,omitempty"`
	AdapterError   string                          `json:"adapter_error,omitempty"`
}

type Answer struct {
	Answer               string
	Evidence             []string
	Uncertainty          string
	Mode                 string
	Data                 map[string]any
	ProjectionVersion    string
	Namespace            string
	AuthorizationObject  string
	AuthorizationVersion string
	AdapterError         string
}

type Explanation = Answer

type service struct {
	workspace string
	repo      repository.ProjectionWorkspace
	versions  repository.Versions
	mode      Mode
	embedder  BuildEmbedder
}

func New(opts Options) Service {
	mode := opts.Mode
	if mode == "" {
		mode = ModeNative
	}
	return service{
		workspace: opts.Workspace,
		repo:      opts.Repo,
		versions:  opts.Versions,
		mode:      mode,
		embedder:  opts.Embedder,
	}
}

func (s service) Mode() Mode {
	return s.mode
}

func (s service) Build(ctx context.Context) (BuildResult, error) {
	var out BuildResult
	artifacts, projection, err := s.buildArtifacts(ctx)
	if err != nil {
		return out, err
	}
	out.Manifest = artifacts.Manifest
	out.BundleManifest = artifacts.BundleManifest
	out.Report = artifacts.BuildReport
	out.BuildData, err = s.executeProjectionBuild(ctx, artifacts, projection)
	if err != nil {
		return out, err
	}
	return out, nil
}

func (s service) Query(ctx context.Context, _ string) (Answer, error) {
	return s.nativeSummaryAnswer(ctx)
}

func (s service) Explain(ctx context.Context, _ string) (Explanation, error) {
	return s.nativeSummaryAnswer(ctx)
}

func (s service) Eval(ctx context.Context) (repository.EvalReport, error) {
	questions, err := s.repo.LoadQuestions(ctx)
	if err != nil {
		return repository.EvalReport{}, err
	}
	results := make([]repository.EvalResult, 0, len(questions))
	for _, question := range questions {
		result := repository.EvalResult{
			ID:       question.ID,
			Question: question.Question,
		}
		answer, err := s.Explain(ctx, question.Question)
		if err != nil {
			result.AdapterError = err.Error()
			results = append(results, result)
			continue
		}
		result.Answer = answer.Answer
		result.Evidence = append([]string(nil), answer.Evidence...)
		result.Uncertainty = answer.Uncertainty
		result.Mode = answer.Mode
		results = append(results, result)
	}
	sortEvalResults(results)
	report := repository.EvalReport{
		Results:       results,
		Total:         len(results),
		AdapterErrors: countAdapterErrors(results),
	}
	if hasher, ok := s.repo.(interface {
		KnowledgeHash(context.Context) (string, error)
	}); ok {
		hash, err := hasher.KnowledgeHash(ctx)
		if err != nil {
			return repository.EvalReport{}, err
		}
		report.KnowledgeHash = hash
		for i := range report.Results {
			report.Results[i].KnowledgeHash = hash
		}
	}
	report.ReportMarkdown = RenderEvalReport(report)
	if err := s.repo.WriteEval(ctx, report); err != nil {
		return repository.EvalReport{}, err
	}
	return report, nil
}

func (s service) Status(ctx context.Context) (repository.Status, error) {
	versions, err := s.requireVersions()
	if err != nil {
		return repository.Status{}, err
	}
	return versions.Status(ctx)
}

func (s service) Diff(ctx context.Context, ref string) (string, error) {
	versions, err := s.requireVersions()
	if err != nil {
		return "", err
	}
	return versions.Diff(ctx, ref)
}

func (s service) Versions(ctx context.Context, limit int) ([]repository.Version, error) {
	versions, err := s.requireVersions()
	if err != nil {
		return nil, err
	}
	return versions.Versions(ctx, limit)
}

func (s service) Commit(ctx context.Context, message string) (repository.CommitResult, error) {
	versions, err := s.requireVersions()
	if err != nil {
		return repository.CommitResult{}, err
	}
	return versions.Commit(ctx, message)
}

func (s service) Release(ctx context.Context, tag string) error {
	versions, err := s.requireVersions()
	if err != nil {
		return err
	}
	status, err := versions.Status(ctx)
	if err != nil {
		return err
	}
	if status.Dirty {
		return fmt.Errorf("release requires a clean workspace")
	}
	if err := s.repo.EvalGate(ctx); err != nil {
		return err
	}
	return versions.Tag(ctx, tag)
}

func (s service) Checkout(ctx context.Context, ref string, opts repository.CheckoutOptions) error {
	versions, err := s.requireVersions()
	if err != nil {
		return err
	}
	return versions.Checkout(ctx, ref, opts)
}

func (s service) requireVersions() (repository.Versions, error) {
	if s.versions == nil {
		return nil, fmt.Errorf("version repository is not configured")
	}
	return s.versions, nil
}

func (s service) buildArtifacts(ctx context.Context) (repository.ArtifactSet, projectionBuild, error) {
	return s.prepareArtifactProjection(ctx)
}

func (s service) nativeSummaryAnswer(ctx context.Context) (Answer, error) {
	manifest, hasManifest, manifestErr := s.currentBundleManifest(ctx)
	if manifestErr != nil {
		return Answer{}, manifestErr
	}
	summaries, err := s.repo.ReadSummaries(ctx)
	if err != nil || len(summaries) == 0 {
		answer := Answer{
			Answer:      "当前知识版本中没有足够证据回答这个问题。请先运行 knote build。",
			Uncertainty: "no local artifact summaries were available",
			Mode:        string(ModeNative),
		}
		applyProjectionMetadata(&answer, manifest, hasManifest)
		return answer, nil
	}
	var b strings.Builder
	b.WriteString("结论\n")
	evidence := make([]string, 0, len(summaries))
	for _, summary := range summaries {
		b.WriteString("- ")
		b.WriteString(summary.Text)
		b.WriteByte('\n')
		evidence = append(evidence, summary.EvidenceChunkIDs...)
	}
	b.WriteString("\n依据\n本回答来自本地已构建知识产物（native artifacts）。")
	answer := Answer{
		Answer:   strings.TrimSpace(b.String()),
		Evidence: evidence,
		Mode:     string(ModeNative),
	}
	applyProjectionMetadata(&answer, manifest, hasManifest)
	return answer, nil
}

func (s service) currentBundleManifest(ctx context.Context) (protocol.ArtifactBundleManifest, bool, error) {
	manifest, err := s.repo.ReadCurrentArtifactManifest(ctx)
	if errors.Is(err, repository.ErrArtifactCurrentNotFound) {
		return protocol.ArtifactBundleManifest{}, false, nil
	}
	if err != nil {
		return protocol.ArtifactBundleManifest{}, false, err
	}
	return manifest, true, nil
}

func applyProjectionMetadata(answer *Answer, manifest protocol.ArtifactBundleManifest, ok bool) {
	if !ok {
		return
	}
	answer.ProjectionVersion = manifest.ProjectionVersion
	answer.Namespace = manifest.Namespace
	answer.AuthorizationObject = manifest.AuthorizationObject
	answer.AuthorizationVersion = manifest.AuthorizationVersion
}

func RenderEvalReport(report repository.EvalReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# knote eval report\n\n")
	fmt.Fprintf(&b, "- total: %d\n", report.Total)
	fmt.Fprintf(&b, "- adapter_errors: %d\n", report.AdapterErrors)
	fmt.Fprintf(&b, "- knowledge_hash: %s\n", report.KnowledgeHash)
	status := "pass"
	if report.AdapterErrors > 0 || report.Total == 0 {
		status = "fail"
	}
	fmt.Fprintf(&b, "- status: %s\n\n", status)
	for i, result := range report.Results {
		fmt.Fprintf(&b, "## %d. %s\n\n", i+1, result.ID)
		fmt.Fprintf(&b, "question: %s\n\n", result.Question)
		if result.AdapterError != "" {
			fmt.Fprintf(&b, "adapter_error: %s\n\n", result.AdapterError)
			continue
		}
		fmt.Fprintf(&b, "answer: %s\n\n", firstNonEmpty(result.Answer, "(empty)"))
		if len(result.Evidence) > 0 {
			fmt.Fprintf(&b, "evidence:\n")
			for _, evidence := range result.Evidence {
				fmt.Fprintf(&b, "- %s\n", evidence)
			}
			b.WriteByte('\n')
		}
		if result.Explanation != "" {
			fmt.Fprintf(&b, "explanation: %s\n\n", result.Explanation)
		}
		if result.Uncertainty != "" {
			fmt.Fprintf(&b, "uncertainty: %s\n\n", result.Uncertainty)
		}
	}
	return b.String()
}

func renderBuildReport(m protocol.ArtifactManifest) string {
	return fmt.Sprintf(`# Build Report

- documents: %d
- chunks: %d
- entities: %d
- relations: %d
- claims: %d
- summaries: %d
`, m.DocumentCount, m.ChunkCount, m.EntityCount, m.RelationCount, m.ClaimCount, m.SummaryCount)
}

type chunk struct {
	span [2]int
	text string
}

func splitChunks(text string, limit int) []chunk {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil
	}
	var chunks []chunk
	start := 0
	for start < len(text) {
		end := start + limit
		if end >= len(text) {
			end = len(text)
		} else {
			for end > start && !utf8.RuneStart(text[end]) {
				end--
			}
			if end == start {
				_, size := utf8.DecodeRuneInString(text[start:])
				end = start + size
			}
		}
		chunks = append(chunks, chunk{span: [2]int{start, end}, text: text[start:end]})
		start = end
	}
	return chunks
}

func fullHash(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}

func canonicalNamespace(value string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(value) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "KnoteKB"
	}
	return b.String()
}

func titleFromContent(text string) string {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(line, "#"))
		if line != "" {
			return line
		}
	}
	return "Untitled"
}

func compactClaim(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	runes := []rune(text)
	if len(runes) > 180 {
		return string(runes[:180]) + "..."
	}
	return text
}

func chunkIDs(chunks []protocol.Chunk) []string {
	ids := make([]string, 0, len(chunks))
	for _, chunk := range chunks {
		ids = append(ids, chunk.ChunkID)
	}
	sort.Strings(ids)
	return ids
}

func sortEvalResults(results []repository.EvalResult) {
	sort.Slice(results, func(i, j int) bool {
		if results[i].ID != results[j].ID {
			return results[i].ID < results[j].ID
		}
		return results[i].Question < results[j].Question
	})
}

func countAdapterErrors(results []repository.EvalResult) int {
	count := 0
	for _, result := range results {
		if strings.TrimSpace(result.AdapterError) != "" {
			count++
		}
	}
	return count
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

const defaultSchemaYAML = `version: 2
artifacts:
  documents: documents.jsonl
  chunks: chunks.jsonl
  entities: entities.jsonl
  relations: relations.jsonl
  claims: claims.jsonl
  graph_bindings: graph_bindings.jsonl
  claim_bindings: claim_bindings.jsonl
  summaries: summaries.jsonl
graph_binding_contract:
  version: 2
  graph_object_type: KnoteResource
  claim_edge_type: KnoteClaimEdge
`
