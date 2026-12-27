package markdown

import (
	"strings"
	"testing"
)

func TestReplaceHeadingSectionWithAndWithoutHeadingLine(t *testing.T) {
	raw := strings.Join([]string{
		"---",
		"title: Runbook",
		"---",
		"# Runbook",
		"",
		"Intro paragraph.",
		"",
		"## Caching",
		"",
		"Old cache rules.",
		"",
		"```sh",
		"## Fake Heading Inside Fence",
		"echo ok",
		"```",
		"",
		"### Eviction",
		"",
		"Old eviction policy.",
		"",
		"## Monitoring",
		"",
		"Metrics stay intact.",
		"",
	}, "\n")

	// 1. Body-only replacement preserves the original `## Caching` heading and replaces subsections.
	got1, err := ReplaceHeadingSection(raw, "Runbook > Caching", "New cache rules.\n\n### Eviction\n\nLRU + TTL.")
	if err != nil {
		t.Fatalf("ReplaceHeadingSection body-only: %v", err)
	}
	if !strings.Contains(got1, "## Caching\n\nNew cache rules.") {
		t.Fatalf("expected preserved heading line, got:\n%s", got1)
	}
	if strings.Contains(got1, "Old cache rules") || strings.Contains(got1, "Old eviction policy") {
		t.Fatalf("old section content leaked:\n%s", got1)
	}
	if !strings.Contains(got1, "## Monitoring\n\nMetrics stay intact.") || !strings.Contains(got1, "title: Runbook") {
		t.Fatalf("surrounding sections corrupted:\n%s", got1)
	}

	// 2. Replacement that already starts with an ATX heading does not duplicate the heading line.
	got2, err := ReplaceHeadingSection(raw, "Caching", "## Caching v2\n\nExplicit heading replacement.")
	if err != nil {
		t.Fatalf("ReplaceHeadingSection explicit heading: %v", err)
	}
	if strings.Count(got2, "## Caching") != 1 || !strings.Contains(got2, "## Caching v2\n\nExplicit heading replacement.") {
		t.Fatalf("unexpected explicit heading replacement:\n%s", got2)
	}

	// 3. Empty content deletes the section cleanly.
	got3, err := ReplaceHeadingSection(raw, "## Monitoring", "")
	if err != nil {
		t.Fatalf("ReplaceHeadingSection delete: %v", err)
	}
	if strings.Contains(got3, "Monitoring") || !strings.Contains(got3, "## Caching") {
		t.Fatalf("unexpected section delete result:\n%s", got3)
	}
}

func TestReplaceHeadingSectionRejectsAmbiguousAndMissing(t *testing.T) {
	raw := "# Guide\n\n## Alpha\n\n### Overview\n\nA.\n\n## Beta\n\n### Overview\n\nB.\n"

	if _, err := ReplaceHeadingSection(raw, "Overview", "New"); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected ambiguous heading error, got %v", err)
	}
	// Full disambiguated path succeeds cleanly.
	got, err := ReplaceHeadingSection(raw, "Guide > Beta > Overview", "Updated B.")
	if err != nil {
		t.Fatalf("disambiguated heading path failed: %v", err)
	}
	if !strings.Contains(got, "### Overview\n\nA.") || !strings.Contains(got, "### Overview\n\nUpdated B.") {
		t.Fatalf("unexpected disambiguated patch:\n%s", got)
	}
	if _, err := ReplaceHeadingSection(raw, "DoesNotExist", "X"); err == nil {
		t.Fatal("expected missing heading error")
	}
}
