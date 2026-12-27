package markdown

import (
	"reflect"
	"strings"
	"testing"

	"github.com/zzqDeco/knote/internal/protocol"
)

func TestParseStructureHeadingsCodeFenceAndRawLinks(t *testing.T) {
	raw := strings.Join([]string{
		"---",
		"title: Payment RFC",
		"depends_on:",
		"  - ./ledger.md",
		"---",
		"# Architecture",
		"",
		"See [[ledger]] and [Auth Spec](../auth/spec.md).",
		"",
		"```go",
		"// [[ignored_in_code_fence]]",
		"func pay() {}",
		"```",
		"",
		"## Settlement",
		"",
		"Inline `[[ignored_inline]]` is skipped, real [[ledger|Ledger Doc]] is captured.",
	}, "\n")

	doc := Parse(raw, "sources/eng/payment-rfc.md", 120)
	if doc.Title != "Payment RFC" {
		t.Fatalf("Title = %q, want Payment RFC", doc.Title)
	}
	if len(doc.Chunks) < 2 {
		t.Fatalf("expected >= 2 chunks, got %d", len(doc.Chunks))
	}
	for i, ch := range doc.Chunks {
		if ch.Span[0] < 0 || ch.Span[1] <= ch.Span[0] || raw[ch.Span[0]:ch.Span[1]] != ch.Text {
			t.Fatalf("chunk %d span mismatch: span=%v text=%q", i, ch.Span, ch.Text)
		}
		if ch.LineSpan[0] < 1 || ch.LineSpan[1] < ch.LineSpan[0] {
			t.Fatalf("chunk %d invalid line span %v", i, ch.LineSpan)
		}
	}
	lastChunk := doc.Chunks[len(doc.Chunks)-1]
	if lastChunk.HeadingPath != "Architecture > Settlement" {
		t.Fatalf("last chunk headingPath = %q, want Architecture > Settlement", lastChunk.HeadingPath)
	}

	known, unique := BuildUniqueBasenameIndex([]string{
		"sources/eng/payment-rfc.md",
		"sources/eng/ledger.md",
		"sources/auth/spec.md",
	})
	firstLinks := CollectChunkCrossDocLinks("sources/eng/payment-rfc.md", doc.Frontmatter, doc.Chunks[0].Text, known, unique)
	wantFirst := []CrossLink{
		{Predicate: protocol.ClaimPredicateDependsOn, TargetPath: "sources/eng/ledger.md"},
		{Predicate: protocol.ClaimPredicateRelatedTo, TargetPath: "sources/auth/spec.md"},
		{Predicate: protocol.ClaimPredicateRelatedTo, TargetPath: "sources/eng/ledger.md"},
	}
	if !reflect.DeepEqual(firstLinks, wantFirst) {
		t.Fatalf("firstLinks = %+v, want %+v", firstLinks, wantFirst)
	}

	// Verify code fence and inline backticks were ignored.
	for _, link := range doc.RawLinks {
		if strings.Contains(link.RawTarget, "ignored") {
			t.Fatalf("code-fenced or backtick link leaked: %+v", link)
		}
	}
}

func TestUniqueBasenameAmbiguityAndUTF8Split(t *testing.T) {
	known, unique := BuildUniqueBasenameIndex([]string{
		"sources/eng/ledger.md",
		"sources/fin/ledger.md",
		"sources/eng/rfc.md",
		"sources/docs/overview.md",
	})
	// Ambiguous bare WikiLink from a neutral directory does not resolve.
	if _, ok := ResolveSourceLink("sources/docs/overview.md", "ledger", known, unique); ok {
		t.Fatal("ambiguous bare WikiLink should not resolve")
	}
	// Explicit relative path still resolves cleanly.
	got, ok := ResolveSourceLink("sources/eng/rfc.md", "./ledger.md", known, unique)
	if !ok || got != "sources/eng/ledger.md" {
		t.Fatalf("relative path = (%q, %v), want (sources/eng/ledger.md, true)", got, ok)
	}
	// UTF-8 multi-byte oversized line splits cleanly along rune boundaries.
	longUTF8 := strings.Repeat("知识库权限", 40)
	doc := Parse(longUTF8, "sources/zh.md", 32)
	if len(doc.Chunks) < 5 {
		t.Fatalf("expected >= 5 UTF-8 chunks, got %d", len(doc.Chunks))
	}
	var rebuilt strings.Builder
	for _, ch := range doc.Chunks {
		rebuilt.WriteString(ch.Text)
	}
	if rebuilt.String() != longUTF8 {
		t.Fatalf("UTF-8 chunks lost bytes on split")
	}
	// CompactClaimText truncates at 180 runes.
	compact := CompactClaimText(strings.Repeat("字", 200))
	if !strings.HasSuffix(compact, "...") || len([]rune(compact)) != 183 {
		t.Fatalf("CompactClaimText len=%d suffix=%q", len([]rune(compact)), compact[len(compact)-5:])
	}
}

func TestLinkMatchKeyCoversEveryResolvedTarget(t *testing.T) {
	sourcePaths := []string{
		"sources/eng/ledger.md",
		"sources/eng/v1.2.md",
		"sources/auth/spec.txt",
		"sources/docs/guide.md",
	}
	known, unique := BuildUniqueBasenameIndex(sourcePaths)
	cases := []struct {
		from   string
		target string
		want   string
	}{
		{"sources/docs/guide.md", "../eng/ledger.md", "sources/eng/ledger.md"},
		{"sources/docs/guide.md", "../eng/ledger", "sources/eng/ledger.md"},
		{"sources/docs/guide.md", "eng/ledger.md#section", "sources/eng/ledger.md"},
		{"sources/docs/guide.md", "ledger", "sources/eng/ledger.md"},
		{"sources/docs/guide.md", "../eng/v1.2.md", "sources/eng/v1.2.md"},
		{"sources/docs/guide.md", "../eng/v1.2", "sources/eng/v1.2.md"},
		{"sources/docs/guide.md", "v1.2", "sources/eng/v1.2.md"},
		{"sources/docs/guide.md", "auth/spec?v=1", "sources/auth/spec.txt"},
		{"sources/docs/guide.md", "spec", "sources/auth/spec.txt"},
	}
	for _, tc := range cases {
		resolved, ok := ResolveSourceLink(tc.from, tc.target, known, unique)
		if !ok || resolved != tc.want {
			t.Fatalf("ResolveSourceLink(%q, %q) = (%q, %v), want (%q, true)", tc.from, tc.target, resolved, ok, tc.want)
		}
		lk := LinkMatchKey(tc.target)
		keys := ChangedPathMatchKeys(resolved)
		found := false
		for _, k := range keys {
			if k == lk {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("LinkMatchKey(%q) = %q not in ChangedPathMatchKeys(%q) = %v", tc.target, lk, resolved, keys)
		}
	}
	if k := LinkMatchKey("https://example.com/a.md"); k != "" {
		t.Fatalf("external URL LinkMatchKey = %q, want empty", k)
	}
	if k := LinkMatchKey("#heading-only"); k != "" {
		t.Fatalf("anchor LinkMatchKey = %q, want empty", k)
	}
}
