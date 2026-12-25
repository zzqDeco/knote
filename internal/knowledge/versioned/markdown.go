package versioned

import (
	"path"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/zzqDeco/knote/internal/protocol"
	"gopkg.in/yaml.v3"
)

const defaultMarkdownChunkLimit = 1000

type docFrontmatter struct {
	Title       string   `yaml:"title"`
	DependsOn   []string `yaml:"depends_on"`
	DerivedFrom []string `yaml:"derived_from"`
	Supports    []string `yaml:"supports"`
	RelatedTo   []string `yaml:"related_to"`
}

type parsedMarkdownDocument struct {
	frontmatter docFrontmatter
	title       string
	chunks      []chunk
}

type crossDocLink struct {
	predicate  protocol.ClaimPredicateSourceKey
	targetPath string
}

func parseMarkdownDocument(raw string, sourcePath string, limit int) parsedMarkdownDocument {
	if limit <= 0 {
		limit = defaultMarkdownChunkLimit
	}
	fm, bodyStartByte, bodyStartLine := parseMarkdownFrontmatter(raw)
	chunks := splitMarkdownChunks(raw, bodyStartByte, bodyStartLine, limit)
	if len(chunks) == 0 && bodyStartByte > 0 {
		// Document contains only frontmatter with no body; fall back to chunking
		// the full non-blank file so every non-blank source yields >= 1 chunk.
		chunks = splitMarkdownChunks(raw, 0, 1, limit)
	}
	title := strings.TrimSpace(fm.Title)
	if title == "" {
		title = titleFromMarkdownBody(raw[bodyStartByte:])
	}
	if title == "" || title == "Untitled" {
		if fallback := titleFromContent(raw); fallback != "" && fallback != "---" {
			title = fallback
		}
	}
	if title == "" || title == "Untitled" {
		base := path.Base(sourcePath)
		title = strings.TrimSuffix(base, path.Ext(base))
	}
	return parsedMarkdownDocument{
		frontmatter: fm,
		title:       title,
		chunks:      chunks,
	}
}

func parseMarkdownFrontmatter(raw string) (docFrontmatter, int, int) {
	var offset int
	switch {
	case strings.HasPrefix(raw, "---\n"):
		offset = 4
	case strings.HasPrefix(raw, "---\r\n"):
		offset = 5
	default:
		return docFrontmatter{}, 0, 1
	}

	lineNum := 2
	yamlStart := offset
	pos := offset
	for pos < len(raw) {
		nl := strings.IndexByte(raw[pos:], '\n')
		var lineEnd, nextPos int
		if nl < 0 {
			lineEnd = len(raw)
			nextPos = len(raw)
		} else {
			lineEnd = pos + nl
			nextPos = lineEnd + 1
		}
		line := strings.TrimSuffix(raw[pos:lineEnd], "\r")
		if line == "---" {
			yamlBlock := raw[yamlStart:pos]
			var fm docFrontmatter
			if err := yaml.Unmarshal([]byte(yamlBlock), &fm); err != nil {
				return docFrontmatter{}, 0, 1
			}
			return fm, nextPos, lineNum + 1
		}
		pos = nextPos
		lineNum++
	}
	return docFrontmatter{}, 0, 1
}

func titleFromMarkdownBody(body string) string {
	var inFence bool
	var fenceChar byte
	var fenceLen int
	firstNonBlank := ""
	for _, rawLine := range strings.Split(body, "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		if !inFence {
			if ch, n, ok := detectFenceOpen(line); ok {
				inFence = true
				fenceChar, fenceLen = ch, n
				continue
			}
			if _, heading, ok := parseATXHeading(line); ok {
				return heading
			}
			trimmed := strings.TrimSpace(line)
			if trimmed != "" && firstNonBlank == "" {
				firstNonBlank = trimmed
			}
		} else if isFenceClose(line, fenceChar, fenceLen) {
			inFence = false
		}
	}
	if firstNonBlank != "" {
		return firstNonBlank
	}
	return "Untitled"
}

type mdRawLine struct {
	start   int
	end     int // excludes trailing '\n' (and '\r')
	nextPos int // start of next line (includes '\n')
	lineNum int
	text    string
}

type mdBlock struct {
	startByte   int
	endByte     int
	startLine   int
	endLine     int
	headingPath string
	isHeading   bool
	isCodeFence bool
}

func splitMarkdownChunks(raw string, startByte, startLine, limit int) []chunk {
	if startByte >= len(raw) {
		return nil
	}
	lines := scanRawLines(raw, startByte, startLine)
	if len(lines) == 0 {
		return nil
	}

	var (
		headings    [6]string
		headingPath string
		blocks      []mdBlock
	)

	buildHeadingPath := func() string {
		parts := make([]string, 0, 6)
		for _, h := range headings {
			if h != "" {
				parts = append(parts, h)
			}
		}
		return strings.Join(parts, " > ")
	}

	i := 0
	for i < len(lines) {
		line := lines[i]
		if strings.TrimSpace(line.text) == "" {
			i++
			continue
		}

		// Fenced code block.
		if ch, n, ok := detectFenceOpen(line.text); ok {
			blockStart := i
			i++
			for i < len(lines) {
				if isFenceClose(lines[i].text, ch, n) {
					i++
					break
				}
				i++
			}
			blockEnd := i - 1
			blocks = append(blocks, mdBlock{
				startByte:   lines[blockStart].start,
				endByte:     lines[blockEnd].end,
				startLine:   lines[blockStart].lineNum,
				endLine:     lines[blockEnd].lineNum,
				headingPath: headingPath,
				isCodeFence: true,
			})
			continue
		}

		// ATX heading.
		if level, title, ok := parseATXHeading(line.text); ok {
			headings[level-1] = title
			for j := level; j < len(headings); j++ {
				headings[j] = ""
			}
			headingPath = buildHeadingPath()
			blocks = append(blocks, mdBlock{
				startByte:   line.start,
				endByte:     line.end,
				startLine:   line.lineNum,
				endLine:     line.lineNum,
				headingPath: headingPath,
				isHeading:   true,
			})
			i++
			continue
		}

		// Paragraph block until blank line, heading, or code fence.
		blockStart := i
		i++
		for i < len(lines) {
			if strings.TrimSpace(lines[i].text) == "" {
				break
			}
			if _, _, ok := detectFenceOpen(lines[i].text); ok {
				break
			}
			if _, _, ok := parseATXHeading(lines[i].text); ok {
				break
			}
			i++
		}
		blockEnd := i - 1
		// If a multi-line paragraph exceeds limit, split into individual line
		// sub-blocks so line boundaries stay intact and pack cleanly with headings.
		if lines[blockEnd].end-lines[blockStart].start > limit && blockEnd > blockStart {
			for j := blockStart; j <= blockEnd; j++ {
				blocks = append(blocks, mdBlock{
					startByte:   lines[j].start,
					endByte:     lines[j].end,
					startLine:   lines[j].lineNum,
					endLine:     lines[j].lineNum,
					headingPath: headingPath,
				})
			}
		} else {
			blocks = append(blocks, mdBlock{
				startByte:   lines[blockStart].start,
				endByte:     lines[blockEnd].end,
				startLine:   lines[blockStart].lineNum,
				endLine:     lines[blockEnd].lineNum,
				headingPath: headingPath,
			})
		}
	}

	var out []chunk
	emitSpan := func(start, end, lineStart, lineEnd int, hp string) {
		s, e, ls, le := trimChunkBounds(raw, start, end, lineStart, lineEnd)
		if s >= e {
			return
		}
		text := raw[s:e]
		if len(text) <= limit {
			out = append(out, chunk{
				span:        [2]int{s, e},
				lineSpan:    [2]int{ls, le},
				headingPath: hp,
				text:        text,
			})
			return
		}
		// Oversized single block (long fenced code block or long single line):
		// split along newline boundaries first, then UTF-8 rune boundaries.
		subLines := scanRawLines(raw[:e], s, ls)
		if len(subLines) > 1 {
			curStart := -1
			curEnd := -1
			curLineStart := 0
			curLineEnd := 0
			flushLines := func() {
				if curStart < 0 {
					return
				}
				ts, te, tls, tle := trimChunkBounds(raw, curStart, curEnd, curLineStart, curLineEnd)
				if ts < te {
					out = append(out, chunk{
						span:        [2]int{ts, te},
						lineSpan:    [2]int{tls, tle},
						headingPath: hp,
						text:        raw[ts:te],
					})
				}
				curStart = -1
			}
			for _, sl := range subLines {
				lineLen := sl.end - sl.start
				if lineLen > limit {
					flushLines()
					out = append(out, splitOversizedSingleLine(raw, sl.start, sl.end, sl.lineNum, hp, limit)...)
					continue
				}
				if curStart >= 0 && sl.end-curStart > limit {
					flushLines()
				}
				if curStart < 0 {
					curStart = sl.start
					curLineStart = sl.lineNum
				}
				curEnd = sl.end
				curLineEnd = sl.lineNum
			}
			flushLines()
			return
		}
		out = append(out, splitOversizedSingleLine(raw, s, e, ls, hp, limit)...)
	}

	var (
		hasPending      bool
		pendingStart    int
		pendingEnd      int
		pendingLineFrom int
		pendingLineTo   int
		pendingHeading  string
	)
	flushPending := func() {
		if !hasPending {
			return
		}
		emitSpan(pendingStart, pendingEnd, pendingLineFrom, pendingLineTo, pendingHeading)
		hasPending = false
	}

	for _, blk := range blocks {
		blkSize := blk.endByte - blk.startByte
		if blkSize > limit {
			flushPending()
			emitSpan(blk.startByte, blk.endByte, blk.startLine, blk.endLine, blk.headingPath)
			continue
		}
		if hasPending {
			if blk.isHeading || blk.headingPath != pendingHeading || blk.endByte-pendingStart > limit {
				flushPending()
			} else {
				pendingEnd = blk.endByte
				pendingLineTo = blk.endLine
				continue
			}
		}
		hasPending = true
		pendingStart = blk.startByte
		pendingEnd = blk.endByte
		pendingLineFrom = blk.startLine
		pendingLineTo = blk.endLine
		pendingHeading = blk.headingPath
	}
	flushPending()
	return out
}

func splitOversizedSingleLine(raw string, start, end, lineNum int, hp string, limit int) []chunk {
	var chunks []chunk
	cur := start
	for cur < end {
		next := cur + limit
		if next >= end {
			next = end
		} else {
			for next > cur && !utf8.RuneStart(raw[next]) {
				next--
			}
			if next == cur {
				_, size := utf8.DecodeRuneInString(raw[cur:end])
				next = cur + size
			}
		}
		ts, te, tls, tle := trimChunkBounds(raw, cur, next, lineNum, lineNum)
		if ts < te {
			chunks = append(chunks, chunk{
				span:        [2]int{ts, te},
				lineSpan:    [2]int{tls, tle},
				headingPath: hp,
				text:        raw[ts:te],
			})
		}
		cur = next
	}
	return chunks
}

func scanRawLines(raw string, startByte, startLine int) []mdRawLine {
	var lines []mdRawLine
	pos := startByte
	lineNum := startLine
	for pos < len(raw) {
		nl := strings.IndexByte(raw[pos:], '\n')
		var lineEnd, nextPos int
		if nl < 0 {
			lineEnd = len(raw)
			nextPos = len(raw)
		} else {
			lineEnd = pos + nl
			nextPos = lineEnd + 1
		}
		textEnd := lineEnd
		if textEnd > pos && raw[textEnd-1] == '\r' {
			textEnd--
		}
		lines = append(lines, mdRawLine{
			start:   pos,
			end:     textEnd,
			nextPos: nextPos,
			lineNum: lineNum,
			text:    raw[pos:textEnd],
		})
		pos = nextPos
		lineNum++
	}
	return lines
}

func trimChunkBounds(raw string, start, end, startLine, endLine int) (int, int, int, int) {
	for start < end && isASCIIBlank(raw[start]) {
		if raw[start] == '\n' {
			startLine++
		}
		start++
	}
	for end > start && isASCIIBlank(raw[end-1]) {
		if raw[end-1] == '\n' {
			endLine--
		}
		end--
	}
	if endLine < startLine {
		endLine = startLine
	}
	return start, end, startLine, endLine
}

func isASCIIBlank(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func detectFenceOpen(line string) (byte, int, bool) {
	trimmed := strings.TrimLeft(line, " \t")
	if len(trimmed) < 3 {
		return 0, 0, false
	}
	ch := trimmed[0]
	if ch != '`' && ch != '~' {
		return 0, 0, false
	}
	count := 0
	for count < len(trimmed) && trimmed[count] == ch {
		count++
	}
	if count < 3 {
		return 0, 0, false
	}
	if ch == '`' && strings.ContainsRune(trimmed[count:], '`') {
		return 0, 0, false
	}
	return ch, count, true
}

func isFenceClose(line string, ch byte, minLen int) bool {
	trimmed := strings.TrimSpace(line)
	if len(trimmed) < minLen {
		return false
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] != ch {
			return false
		}
	}
	return true
}

func parseATXHeading(line string) (int, string, bool) {
	trimmed := strings.TrimLeft(line, " \t")
	if len(trimmed) == 0 || trimmed[0] != '#' {
		return 0, "", false
	}
	level := 0
	for level < len(trimmed) && level < 6 && trimmed[level] == '#' {
		level++
	}
	if level == 0 || level >= len(trimmed) || (trimmed[level] != ' ' && trimmed[level] != '\t') {
		return 0, "", false
	}
	rest := strings.TrimSpace(trimmed[level:])
	// Strip optional closing sequence of '#' preceded by space.
	if idx := strings.LastIndexAny(rest, " \t"); idx >= 0 {
		tail := strings.TrimSpace(rest[idx:])
		if len(tail) > 0 && strings.Trim(tail, "#") == "" {
			rest = strings.TrimSpace(rest[:idx])
		}
	}
	if rest == "" {
		return 0, "", false
	}
	return level, rest, true
}

// extractInlineMarkdownLinks returns link targets from standard Markdown links
// `[label](target)` and WikiLinks `[[target]]` outside fenced code blocks and
// inline backtick spans.
func extractInlineMarkdownLinks(text string) []string {
	var targets []string
	var inFence bool
	var fenceChar byte
	var fenceLen int

	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		if !inFence {
			if ch, n, ok := detectFenceOpen(line); ok {
				inFence = true
				fenceChar, fenceLen = ch, n
				continue
			}
		} else {
			if isFenceClose(line, fenceChar, fenceLen) {
				inFence = false
			}
			continue
		}
		targets = append(targets, extractLinksFromLine(line)...)
	}
	return targets
}

func extractLinksFromLine(line string) []string {
	var out []string
	i := 0
	for i < len(line) {
		// Skip inline backtick code spans.
		if line[i] == '`' {
			ticks := 0
			for i+ticks < len(line) && line[i+ticks] == '`' {
				ticks++
			}
			end := strings.Index(line[i+ticks:], strings.Repeat("`", ticks))
			if end >= 0 {
				i = i + ticks + end + ticks
				continue
			}
			i += ticks
			continue
		}

		// WikiLink: [[target]] or [[target|alias]] or [[target#heading]]
		if i+1 < len(line) && line[i] == '[' && line[i+1] == '[' {
			closeIdx := strings.Index(line[i+2:], "]]")
			if closeIdx > 0 {
				inner := line[i+2 : i+2+closeIdx]
				if pipe := strings.IndexByte(inner, '|'); pipe >= 0 {
					inner = inner[:pipe]
				}
				if hash := strings.IndexByte(inner, '#'); hash >= 0 {
					inner = inner[:hash]
				}
				inner = strings.TrimSpace(inner)
				if inner != "" {
					out = append(out, inner)
				}
				i = i + 2 + closeIdx + 2
				continue
			}
		}

		// Markdown link: [label](target) (excluding images ![alt](src))
		if line[i] == '[' && (i == 0 || line[i-1] != '!') {
			closeBracket := strings.IndexByte(line[i+1:], ']')
			if closeBracket >= 0 {
				afterBracket := i + 1 + closeBracket + 1
				if afterBracket < len(line) && line[afterBracket] == '(' {
					closeParen := strings.IndexByte(line[afterBracket+1:], ')')
					if closeParen > 0 {
						rawTarget := strings.TrimSpace(line[afterBracket+1 : afterBracket+1+closeParen])
						if strings.HasPrefix(rawTarget, "<") {
							if endAngle := strings.IndexByte(rawTarget, '>'); endAngle > 1 {
								rawTarget = rawTarget[1:endAngle]
							}
						} else if sp := strings.IndexAny(rawTarget, " \t"); sp > 0 {
							rawTarget = rawTarget[:sp]
						}
						if rawTarget != "" {
							out = append(out, rawTarget)
						}
						i = afterBracket + 1 + closeParen + 1
						continue
					}
				}
			}
		}
		i++
	}
	return out
}

func buildUniqueBasenameIndex(sources []loadedSource) (map[string]struct{}, map[string]string) {
	known := make(map[string]struct{}, len(sources))
	stemCounts := make(map[string]int, len(sources))
	stemPaths := make(map[string]string, len(sources))
	for _, s := range sources {
		known[s.source.Path] = struct{}{}
		base := path.Base(s.source.Path)
		stem := strings.ToLower(strings.TrimSuffix(base, path.Ext(base)))
		stemCounts[stem]++
		stemPaths[stem] = s.source.Path
	}
	unique := make(map[string]string, len(stemPaths))
	for stem, count := range stemCounts {
		if count == 1 {
			unique[stem] = stemPaths[stem]
		}
	}
	return known, unique
}

func resolveSourceLink(
	currentSourcePath string,
	rawTarget string,
	knownPaths map[string]struct{},
	uniqueBasenames map[string]string,
) (string, bool) {
	target := strings.TrimSpace(rawTarget)
	if target == "" || strings.HasPrefix(target, "#") || strings.Contains(target, "\\") {
		return "", false
	}
	lower := strings.ToLower(target)
	for _, scheme := range []string{"http://", "https://", "mailto:", "tel:", "data:", "file:"} {
		if strings.HasPrefix(lower, scheme) {
			return "", false
		}
	}
	if idx := strings.IndexAny(target, "#?"); idx >= 0 {
		target = strings.TrimSpace(target[:idx])
	}
	if target == "" || strings.HasPrefix(target, "/") {
		return "", false
	}

	tryCandidates := func(base string) (string, bool) {
		for _, suffix := range []string{"", ".md", ".txt"} {
			candidate := base + suffix
			if !strings.HasPrefix(candidate, "sources/") {
				continue
			}
			if _, ok := knownPaths[candidate]; ok && candidate != currentSourcePath {
				return candidate, true
			}
		}
		return "", false
	}

	// 1. Relative to the current document directory.
	relClean := path.Clean(path.Join(path.Dir(currentSourcePath), target))
	if resolved, ok := tryCandidates(relClean); ok {
		return resolved, true
	}

	// 2. Relative to workspace sources/ root.
	rootClean := path.Clean(path.Join("sources", strings.TrimPrefix(target, "sources/")))
	if resolved, ok := tryCandidates(rootClean); ok {
		return resolved, true
	}

	// 3. Unique basename match for bare WikiLinks (no '/').
	if !strings.Contains(target, "/") {
		stem := strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(target, ".md"), ".txt"))
		if resolved, ok := uniqueBasenames[stem]; ok && resolved != currentSourcePath {
			return resolved, true
		}
	}
	return "", false
}

func collectChunkCrossDocLinks(
	currentSourcePath string,
	fm docFrontmatter,
	chunkText string,
	knownPaths map[string]struct{},
	uniqueBasenames map[string]string,
) []crossDocLink {
	seen := make(map[crossDocLink]struct{})
	add := func(pred protocol.ClaimPredicateSourceKey, rawTarget string) {
		target, ok := resolveSourceLink(currentSourcePath, rawTarget, knownPaths, uniqueBasenames)
		if !ok {
			return
		}
		link := crossDocLink{predicate: pred, targetPath: target}
		seen[link] = struct{}{}
	}

	// Document-level frontmatter edges apply to every chunk of the document so
	// queries matching any section traverse declared document dependencies.
	for _, target := range fm.DependsOn {
		add(protocol.ClaimPredicateDependsOn, target)
	}
	for _, target := range fm.DerivedFrom {
		add(protocol.ClaimPredicateDerivedFrom, target)
	}
	for _, target := range fm.Supports {
		add(protocol.ClaimPredicateSupports, target)
	}
	for _, target := range fm.RelatedTo {
		add(protocol.ClaimPredicateRelatedTo, target)
	}
	for _, target := range extractInlineMarkdownLinks(chunkText) {
		add(protocol.ClaimPredicateRelatedTo, target)
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]crossDocLink, 0, len(seen))
	for link := range seen {
		out = append(out, link)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].predicate != out[j].predicate {
			return out[i].predicate < out[j].predicate
		}
		return out[i].targetPath < out[j].targetPath
	})
	return out
}
