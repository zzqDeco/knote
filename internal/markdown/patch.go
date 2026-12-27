package markdown

import (
	"fmt"
	"strings"
)

type headingSection struct {
	level       int
	title       string
	headingPath string
	lineStart   int
	lineTextEnd int
	sectionEnd  int
}

// ReplaceHeadingSection replaces (or deletes when newContent is blank) the
// Markdown section identified by headingQuery while respecting YAML frontmatter
// and fenced code blocks.
//
// Matching is case-insensitive and strips optional leading '#':
//  1. Exact normalized heading path match (e.g. "Architecture > Caching").
//  2. Unique leaf heading title match (e.g. "Caching") when pass 1 finds none.
//
// Ambiguous matches fail closed with an error so callers never silently edit
// the wrong section. When newContent does not start with an ATX heading line,
// the original ATX heading line is preserved automatically.
func ReplaceHeadingSection(raw, headingQuery, newContent string) (string, error) {
	want := normalizeHeadingQueryPath(headingQuery)
	if want == "" {
		return "", fmt.Errorf("heading must not be empty")
	}
	sections := scanHeadingSections(raw)
	if len(sections) == 0 {
		return "", fmt.Errorf("heading %q not found", headingQuery)
	}

	var exactMatches []headingSection
	for _, sec := range sections {
		if normalizeHeadingQueryPath(sec.headingPath) == want {
			exactMatches = append(exactMatches, sec)
		}
	}
	var target headingSection
	switch len(exactMatches) {
	case 1:
		target = exactMatches[0]
	case 0:
		var leafMatches []headingSection
		for _, sec := range sections {
			if strings.ToLower(strings.TrimSpace(sec.title)) == want {
				leafMatches = append(leafMatches, sec)
			}
		}
		switch len(leafMatches) {
		case 1:
			target = leafMatches[0]
		case 0:
			return "", fmt.Errorf("heading %q not found", headingQuery)
		default:
			paths := make([]string, len(leafMatches))
			for i, m := range leafMatches {
				paths[i] = m.headingPath
			}
			return "", fmt.Errorf("ambiguous heading %q matches %d sections (%s); specify full heading path", headingQuery, len(leafMatches), strings.Join(paths, ", "))
		}
	default:
		return "", fmt.Errorf("ambiguous heading %q matches %d sections; use edits mode", headingQuery, len(exactMatches))
	}

	prefix := raw[:target.lineStart]
	suffix := raw[target.sectionEnd:]
	trimmedNew := strings.TrimSpace(newContent)

	if trimmedNew == "" {
		return joinMarkdownPieces(prefix, "", suffix), nil
	}

	var replacement string
	firstNonBlank := firstNonBlankLine(newContent)
	if _, _, hasHeading := parseATXHeading(firstNonBlank); hasHeading {
		replacement = strings.TrimRight(strings.TrimLeft(newContent, "\r\n"), " \t\r\n")
	} else {
		origHeading := strings.TrimRight(raw[target.lineStart:target.lineTextEnd], " \t\r\n")
		body := strings.TrimRight(strings.TrimLeft(newContent, "\r\n"), " \t\r\n")
		replacement = origHeading + "\n\n" + body
	}
	return joinMarkdownPieces(prefix, replacement, suffix), nil
}

func scanHeadingSections(raw string) []headingSection {
	_, bodyStartByte, bodyStartLine := parseFrontmatter(raw)
	lines := scanRawLines(raw, bodyStartByte, bodyStartLine)
	if len(lines) == 0 {
		return nil
	}

	var (
		headings  [6]string
		sections  []headingSection
		inFence   bool
		fenceChar byte
		fenceLen  int
	)
	buildPath := func() string {
		parts := make([]string, 0, 6)
		for _, h := range headings {
			if h != "" {
				parts = append(parts, h)
			}
		}
		return strings.Join(parts, " > ")
	}

	for _, line := range lines {
		if !inFence {
			if ch, n, ok := detectFenceOpen(line.text); ok {
				inFence = true
				fenceChar, fenceLen = ch, n
				continue
			}
			if level, title, ok := parseATXHeading(line.text); ok {
				headings[level-1] = title
				for j := level; j < len(headings); j++ {
					headings[j] = ""
				}
				sections = append(sections, headingSection{
					level:       level,
					title:       title,
					headingPath: buildPath(),
					lineStart:   line.start,
					lineTextEnd: line.end,
					sectionEnd:  len(raw),
				})
			}
		} else if isFenceClose(line.text, fenceChar, fenceLen) {
			inFence = false
		}
	}

	for i := range sections {
		for j := i + 1; j < len(sections); j++ {
			if sections[j].level <= sections[i].level {
				sections[i].sectionEnd = sections[j].lineStart
				break
			}
		}
	}
	return sections
}

func normalizeHeadingQueryPath(s string) string {
	parts := strings.Split(s, ">")
	cleaned := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(p), "#"))
		if trimmed != "" {
			cleaned = append(cleaned, strings.ToLower(trimmed))
		}
	}
	return strings.Join(cleaned, " > ")
}

func firstNonBlankLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		trimmed := strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(trimmed) != "" {
			return trimmed
		}
	}
	return ""
}

func joinMarkdownPieces(prefix, middle, suffix string) string {
	var parts []string
	if strings.TrimSpace(prefix) != "" {
		parts = append(parts, strings.TrimRight(prefix, " \t\r\n"))
	}
	if strings.TrimSpace(middle) != "" {
		parts = append(parts, strings.TrimRight(middle, " \t\r\n"))
	}
	if strings.TrimSpace(suffix) != "" {
		parts = append(parts, strings.TrimLeft(strings.TrimRight(suffix, " \t\r\n"), "\r\n"))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, "\n\n") + "\n"
}
