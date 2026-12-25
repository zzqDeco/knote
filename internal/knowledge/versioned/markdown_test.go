package versioned

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zzqDeco/knote/internal/protocol"
	"github.com/zzqDeco/knote/internal/repository"
	"github.com/zzqDeco/knote/internal/repository/local"
)

func TestParseMarkdownDocumentFrontmatterHeadingsFencesAndSpans(t *testing.T) {
	raw := strings.Join([]string{
		"---",
		"title: \"Service Design\"",
		"depends_on:",
		"  - ./auth.md",
		"derived_from:",
		"  - specs/base.md",
		"supports:",
		"  - roadmap.md",
		"related_to:",
		"  - glossary",
		"---",
		"# Architecture",
		"",
		"Intro paragraph explaining the service.",
		"",
		"## Storage",
		"",
		"```go",
		"# Not a Heading",
		"// [ignored](./ignored.md) and [[ignored-wiki]]",
		"func load() {}",
		"```",
		"",
		"### Caching",
		"",
		"Cache notes with [Auth Guide](./auth.md#section) and [[Glossary|term]].",
		"Ignore inline `[not-a-link](./nope.md)` and `[[not-wiki]]` and ![img](./pic.png) and [web](https://example.com).",
	}, "\n") + "\n"

	parsed := parseMarkdownDocument(raw, "sources/eng/design.md", 120)
	if parsed.title != "Service Design" {
		t.Fatalf("title = %q, want %q", parsed.title, "Service Design")
	}
	if len(parsed.frontmatter.DependsOn) != 1 || parsed.frontmatter.DependsOn[0] != "./auth.md" {
		t.Fatalf("depends_on = %+v", parsed.frontmatter.DependsOn)
	}
	if len(parsed.frontmatter.DerivedFrom) != 1 || parsed.frontmatter.DerivedFrom[0] != "specs/base.md" {
		t.Fatalf("derived_from = %+v", parsed.frontmatter.DerivedFrom)
	}
	if len(parsed.frontmatter.Supports) != 1 || parsed.frontmatter.Supports[0] != "roadmap.md" {
		t.Fatalf("supports = %+v", parsed.frontmatter.Supports)
	}
	if len(parsed.frontmatter.RelatedTo) != 1 || parsed.frontmatter.RelatedTo[0] != "glossary" {
		t.Fatalf("related_to = %+v", parsed.frontmatter.RelatedTo)
	}

	if len(parsed.chunks) < 3 {
		t.Fatalf("expected >= 3 structured chunks, got %d", len(parsed.chunks))
	}

	var sawStorageFence, sawCachingHeading bool
	for idx, ch := range parsed.chunks {
		if ch.span[0] < 0 || ch.span[1] > len(raw) || ch.span[0] >= ch.span[1] {
			t.Fatalf("chunk %d invalid byte span: %v", idx, ch.span)
		}
		if raw[ch.span[0]:ch.span[1]] != ch.text {
			t.Fatalf("chunk %d span slice mismatch:\nslice=%q\n text=%q", idx, raw[ch.span[0]:ch.span[1]], ch.text)
		}
		if ch.lineSpan[0] < 1 || ch.lineSpan[1] < ch.lineSpan[0] {
			t.Fatalf("chunk %d invalid line span: %v", idx, ch.lineSpan)
		}
		if strings.Contains(ch.headingPath, "Not a Heading") {
			t.Fatalf("fenced code block comment leaked into heading path: %q", ch.headingPath)
		}
		if strings.Contains(ch.text, "func load()") {
			sawStorageFence = true
			if ch.headingPath != "Architecture > Storage" {
				t.Fatalf("code fence heading path = %q, want %q", ch.headingPath, "Architecture > Storage")
			}
			// Verify the whole code fence stayed intact in one chunk.
			if !strings.Contains(ch.text, "```go") || !strings.HasSuffix(ch.text, "```") {
				t.Fatalf("code fence split unexpectedly: %q", ch.text)
			}
		}
		if strings.Contains(ch.text, "Cache notes") {
			sawCachingHeading = true
			if ch.headingPath != "Architecture > Storage > Caching" {
				t.Fatalf("caching heading path = %q, want %q", ch.headingPath, "Architecture > Storage > Caching")
			}
		}
	}
	if !sawStorageFence || !sawCachingHeading {
		t.Fatalf("missing expected chunks: sawStorageFence=%v sawCachingHeading=%v", sawStorageFence, sawCachingHeading)
	}
}

func TestParseMarkdownMalformedFrontmatterFallsBackCleanly(t *testing.T) {
	raw := "---\n: [not valid yaml\n---\n# Real Heading\n\nBody text.\n"
	parsed := parseMarkdownDocument(raw, "sources/fallback.md", defaultMarkdownChunkLimit)
	if parsed.title != "Real Heading" {
		t.Fatalf("fallback title = %q, want %q", parsed.title, "Real Heading")
	}
	if len(parsed.chunks) < 2 {
		t.Fatalf("expected >= 2 chunks when frontmatter YAML is malformed, got %+v", parsed.chunks)
	}
	var sawHeadingChunk bool
	for _, ch := range parsed.chunks {
		if ch.headingPath == "Real Heading" && strings.Contains(ch.text, "Body text.") {
			sawHeadingChunk = true
		}
	}
	if !sawHeadingChunk {
		t.Fatalf("expected heading chunk in fallback chunks, got %+v", parsed.chunks)
	}
}

func TestCollectChunkCrossDocLinksResolutionAndFiltering(t *testing.T) {
	paths := []string{
		"sources/eng/design.md",
		"sources/eng/auth.md",
		"sources/specs/base.md",
		"sources/glossary.md",
		"sources/dup/readme.md",
		"sources/other/readme.md",
	}
	loaded := make([]loadedSource, 0, len(paths))
	for _, p := range paths {
		loaded = append(loaded, loadedSource{source: repository.Source{Path: p}})
	}
	known, uniqueBase := buildUniqueBasenameIndex(loaded)
	if _, ambiguous := uniqueBase["readme"]; ambiguous {
		t.Fatalf("ambiguous basename 'readme' must not appear in uniqueBasenames: %+v", uniqueBase)
	}

	fm := docFrontmatter{
		DependsOn:   []string{"./auth.md", "./design.md"}, // self-link ignored
		DerivedFrom: []string{"specs/base.md"},
		RelatedTo:   []string{"readme"}, // ambiguous basename ignored
	}
	text := strings.Join([]string{
		"See [Auth](./auth.md#oauth), [Base](specs/base.md), [[Glossary|terms]], [[readme]],",
		"inline `[code](./auth.md)` and `[[glossary]]`, image ![pic](./auth.md), and [ext](https://example.com).",
		"```md",
		"[fenced](./auth.md) [[glossary]]",
		"```",
	}, "\n")

	links := collectChunkCrossDocLinks("sources/eng/design.md", fm, text, known, uniqueBase)
	want := []crossDocLink{
		{predicate: protocol.ClaimPredicateDependsOn, targetPath: "sources/eng/auth.md"},
		{predicate: protocol.ClaimPredicateDerivedFrom, targetPath: "sources/specs/base.md"},
		{predicate: protocol.ClaimPredicateRelatedTo, targetPath: "sources/eng/auth.md"},
		{predicate: protocol.ClaimPredicateRelatedTo, targetPath: "sources/glossary.md"},
		{predicate: protocol.ClaimPredicateRelatedTo, targetPath: "sources/specs/base.md"},
	}
	if len(links) != len(want) {
		t.Fatalf("links = %+v, want %+v", links, want)
	}
	for i := range want {
		if links[i] != want[i] {
			t.Fatalf("link[%d] = %+v, want %+v", i, links[i], want[i])
		}
	}

	// Plain-text chunks still inherit document-level frontmatter edges without chunk 0's inline links.
	linksChunk1 := collectChunkCrossDocLinks("sources/eng/design.md", fm, "Plain text without links.", known, uniqueBase)
	wantChunk1 := []crossDocLink{
		{predicate: protocol.ClaimPredicateDependsOn, targetPath: "sources/eng/auth.md"},
		{predicate: protocol.ClaimPredicateDerivedFrom, targetPath: "sources/specs/base.md"},
	}
	if len(linksChunk1) != len(wantChunk1) {
		t.Fatalf("chunk 1 links = %+v, want %+v", linksChunk1, wantChunk1)
	}
	for i := range wantChunk1 {
		if linksChunk1[i] != wantChunk1[i] {
			t.Fatalf("chunk 1 link[%d] = %+v, want %+v", i, linksChunk1[i], wantChunk1[i])
		}
	}
}

func TestNativeBuildEmitsCrossDocGraphFullStatementAndReusesChunks(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	sourcesDir := filepath.Join(workspace, "sources")
	if err := os.MkdirAll(filepath.Join(sourcesDir, "eng"), 0o755); err != nil {
		t.Fatal(err)
	}

	longTailKeyword := "TAIL_KEYWORD_BEYOND_180_RUNES_ZXQ99"
	alphaBody := strings.Join([]string{
		"---",
		"title: Alpha Runbook",
		"depends_on:",
		"  - ./beta.md",
		"---",
		"# Alpha",
		"",
		"## Operations",
		"",
		strings.Repeat("operational detail text ", 10) + longTailKeyword + " see [[beta]].",
	}, "\n") + "\n"
	betaBody := "# Beta Reference\n\nTarget beta specification.\n"

	if err := os.WriteFile(filepath.Join(sourcesDir, "eng", "alpha.md"), []byte(alphaBody), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sourcesDir, "eng", "beta.md"), []byte(betaBody), 0o644); err != nil {
		t.Fatal(err)
	}

	store := local.New(workspace)
	svc := New(Options{Workspace: workspace, Repo: store, Mode: ModeNative})
	if _, err := svc.Build(ctx); err != nil {
		t.Fatalf("first Build: %v", err)
	}

	bundle, err := store.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Verify chunks.jsonl has HeadingPath & LineSpan.
	var sawAlphaChunk bool
	for _, line := range strings.Split(strings.TrimSpace(string(bundle.Files["chunks.jsonl"])), "\n") {
		if line == "" {
			continue
		}
		var ch protocol.Chunk
		if err := json.Unmarshal([]byte(line), &ch); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(ch.Text, longTailKeyword) {
			sawAlphaChunk = true
			if ch.HeadingPath != "Alpha > Operations" {
				t.Fatalf("chunk heading_path = %q, want %q", ch.HeadingPath, "Alpha > Operations")
			}
			if ch.LineSpan[0] < 6 || ch.LineSpan[1] < ch.LineSpan[0] {
				t.Fatalf("unexpected chunk line_span = %v", ch.LineSpan)
			}
		}
	}
	if !sawAlphaChunk {
		t.Fatal("missing alpha chunk with long tail keyword")
	}

	// 2. Verify Statement entity keeps full chunk text (not truncated at 180 runes).
	var sawFullStatement bool
	for _, line := range strings.Split(strings.TrimSpace(string(bundle.Files["entities.jsonl"])), "\n") {
		if line == "" {
			continue
		}
		var ent protocol.Entity
		if err := json.Unmarshal([]byte(line), &ent); err != nil {
			t.Fatal(err)
		}
		if ent.Type == "Statement" && strings.Contains(ent.Name, longTailKeyword) {
			sawFullStatement = true
		}
	}
	if !sawFullStatement {
		t.Fatal("Statement entity did not preserve full chunk text beyond 180 runes")
	}

	// 3. Verify relations.jsonl contains deterministic cross-document depends_on and related_to edges.
	var sawDependsOn, sawRelatedTo bool
	for _, line := range strings.Split(strings.TrimSpace(string(bundle.Files["relations.jsonl"])), "\n") {
		if line == "" {
			continue
		}
		var rel protocol.Relation
		if err := json.Unmarshal([]byte(line), &rel); err != nil {
			t.Fatal(err)
		}
		switch rel.Predicate {
		case string(protocol.ClaimPredicateDependsOn):
			sawDependsOn = true
		case string(protocol.ClaimPredicateRelatedTo):
			sawRelatedTo = true
		}
	}
	if !sawDependsOn || !sawRelatedTo {
		t.Fatalf("expected depends_on and related_to in relations.jsonl; got depends_on=%v related_to=%v\n%s",
			sawDependsOn, sawRelatedTo, string(bundle.Files["relations.jsonl"]))
	}

	// 4. Verify incremental rebuild reuses unchanged alpha.md chunks cleanly when beta.md changes.
	if err := os.WriteFile(filepath.Join(sourcesDir, "eng", "beta.md"), []byte("# Beta Reference\n\nUpdated beta specification.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Build(ctx); err != nil {
		t.Fatalf("second Build: %v", err)
	}
	bundle2, err := store.ReadCurrentArtifactBundle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var sawReusedHeading bool
	for _, line := range strings.Split(strings.TrimSpace(string(bundle2.Files["chunks.jsonl"])), "\n") {
		if line == "" {
			continue
		}
		var ch protocol.Chunk
		if err := json.Unmarshal([]byte(line), &ch); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(ch.Text, longTailKeyword) && ch.HeadingPath == "Alpha > Operations" && ch.LineSpan == [2]int{8, 10} {
			sawReusedHeading = true
		}
	}
	if !sawReusedHeading {
		t.Fatalf("incremental rebuild lost preserved HeadingPath/LineSpan on reused chunk: %s", string(bundle2.Files["chunks.jsonl"]))
	}
}
