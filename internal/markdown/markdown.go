package markdown

import (
	"path"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/zzqDeco/knote/internal/protocol"
	"gopkg.in/yaml.v3"
)

// DefaultChunkLimit is the default byte budget per structure-aware Markdown chunk.
const DefaultChunkLimit = 1000

// Frontmatter captures supported YAML frontmatter document metadata and typed
// cross-document graph relations.
type Frontmatter struct {
	Title       string   `yaml:"title" json:"title,omitempty"`
	DependsOn   []string `yaml:"depends_on" json:"depends_on,omitempty"`
	DerivedFrom []string `yaml:"derived_from" json:"derived_from,omitempty"`
	Supports    []string `yaml:"supports" json:"supports,omitempty"`
	RelatedTo   []string `yaml:"related_to" json:"related_to,omitempty"`
}

// Chunk represents a single structure-aware byte/line span inside a Markdown document.
type Chunk struct {
	Span        [2]int
	LineSpan    [2]int
	HeadingPath string
	Text        string
	InlineLinks []string
}

// CrossLink is a resolved typed cross-document link edge.
type CrossLink struct {
	Predicate  protocol.ClaimPredicateSourceKey
	TargetPath string
}

// RawLink captures an unresolved outgoing link target extracted from frontmatter
// or inline Markdown/WikiLink syntax for a specific chunk ordinal.
type RawLink struct {
	ChunkOrdinal int                              `json:"chunk_ordinal"`
	Predicate    protocol.ClaimPredicateSourceKey `json:"predicate"`
	RawTarget    string                           `json:"raw_target"`
}

// Document is the deterministic structure-aware parse output for a Markdown source.
type Document struct {
	Frontmatter Frontmatter
	Title       string
	Chunks      []Chunk
	RawLinks    []RawLink
}

// Parse splits raw Markdown into structure-aware chunks (respecting YAML
// frontmatter, ATX heading hierarchy, and fenced code blocks) and extracts raw
// cross-document links per chunk.
func Parse(raw string, sourcePath string, limit int) Document {
	if limit <= 0 {
		limit = DefaultChunkLimit
	}
	fm, bodyStartByte, bodyStartLine := parseFrontmatter(raw)
	chunks := splitChunks(raw, bodyStartByte, bodyStartLine, limit)
	if len(chunks) == 0 && bodyStartByte > 0 {
		// Document contains only frontmatter with no body; fall back to chunking
		// the full non-blank file so every non-blank source yields >= 1 chunk.
		chunks = splitChunks(raw, 0, 1, limit)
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

	rawLinkSet := make(map[RawLink]struct{})
	addRaw := func(ordinal int, pred protocol.ClaimPredicateSourceKey, target string) {
		trimmed := strings.TrimSpace(target)
		if trimmed == "" {
			return
		}
		rawLinkSet[RawLink{ChunkOrdinal: ordinal, Predicate: pred, RawTarget: trimmed}] = struct{}{}
	}
	for ordinal := range chunks {
		inline := ExtractInlineLinks(chunks[ordinal].Text)
		chunks[ordinal].InlineLinks = inline
		for _, target := range fm.DependsOn {
			addRaw(ordinal, protocol.ClaimPredicateDependsOn, target)
		}
		for _, target := range fm.DerivedFrom {
			addRaw(ordinal, protocol.ClaimPredicateDerivedFrom, target)
		}
		for _, target := range fm.Supports {
			addRaw(ordinal, protocol.ClaimPredicateSupports, target)
		}
		for _, target := range fm.RelatedTo {
			addRaw(ordinal, protocol.ClaimPredicateRelatedTo, target)
		}
		for _, target := range inline {
			addRaw(ordinal, protocol.ClaimPredicateRelatedTo, target)
		}
	}

	rawLinks := make([]RawLink, 0, len(rawLinkSet))
	for link := range rawLinkSet {
		rawLinks = append(rawLinks, link)
	}
	sort.Slice(rawLinks, func(i, j int) bool {
		if rawLinks[i].ChunkOrdinal != rawLinks[j].ChunkOrdinal {
			return rawLinks[i].ChunkOrdinal < rawLinks[j].ChunkOrdinal
		}
		if rawLinks[i].Predicate != rawLinks[j].Predicate {
			return rawLinks[i].Predicate < rawLinks[j].Predicate
		}
		return rawLinks[i].RawTarget < rawLinks[j].RawTarget
	})

	return Document{
		Frontmatter: fm,
		Title:       title,
		Chunks:      chunks,
		RawLinks:    rawLinks,
	}
}

// CompactClaimText normalizes whitespace and truncates a chunk text into a
// deterministic claim summary string (max 180 runes + "...").
func CompactClaimText(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	runes := []rune(text)
	if len(runes) > 180 {
		return string(runes[:180]) + "..."
	}
	return text
}

func parseFrontmatter(raw string) (Frontmatter, int, int) {
	var offset int
	switch {
	case strings.HasPrefix(raw, "---\n"):
		offset = 4
	case strings.HasPrefix(raw, "---\r\n"):
		offset = 5
	default:
		return Frontmatter{}, 0, 1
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
			var fm Frontmatter
			if err := yaml.Unmarshal([]byte(yamlBlock), &fm); err != nil {
				return Frontmatter{}, 0, 1
			}
			return fm, nextPos, lineNum + 1
		}
		pos = nextPos
		lineNum++
	}
	return Frontmatter{}, 0, 1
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

func titleFromContent(text string) string {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(line, "#"))
		if line != "" {
			return line
		}
	}
	return "Untitled"
}

type mdRawLine struct {
	start   int
	end     int
	nextPos int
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

func splitChunks(raw string, startByte, startLine, limit int) []Chunk {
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

	var out []Chunk
	emitSpan := func(start, end, lineStart, lineEnd int, hp string) {
		s, e, ls, le := trimChunkBounds(raw, start, end, lineStart, lineEnd)
		if s >= e {
			return
		}
		text := raw[s:e]
		if len(text) <= limit {
			out = append(out, Chunk{
				Span:        [2]int{s, e},
				LineSpan:    [2]int{ls, le},
				HeadingPath: hp,
				Text:        text,
			})
			return
		}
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
					out = append(out, Chunk{
						Span:        [2]int{ts, te},
						LineSpan:    [2]int{tls, tle},
						HeadingPath: hp,
						Text:        raw[ts:te],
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

func splitOversizedSingleLine(raw string, start, end, lineNum int, hp string, limit int) []Chunk {
	var chunks []Chunk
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
			chunks = append(chunks, Chunk{
				Span:        [2]int{ts, te},
				LineSpan:    [2]int{tls, tle},
				HeadingPath: hp,
				Text:        raw[ts:te],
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

// ExtractInlineLinks returns link targets from standard Markdown links
// `[label](target)` and WikiLinks `[[target]]` outside fenced code blocks and
// inline backtick spans.
func ExtractInlineLinks(text string) []string {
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

// SourceKeyStem returns the canonical lowercase filename stem (without the
// final file extension) for a canonical source path, matching
// BuildUniqueBasenameIndex semantics.
func SourceKeyStem(sourceKey string) string {
	base := path.Base(sourceKey)
	return strings.ToLower(strings.TrimSuffix(base, path.Ext(base)))
}

// LinkMatchKey normalizes a raw Markdown/WikiLink/frontmatter target or
// canonical source path into a lowercase extension-stripped basename key used
// to index incoming links in O(1) without scanning unrelated documents.
// Returns "" for external URLs, fragment-only anchors, or invalid targets.
func LinkMatchKey(rawOrPath string) string {
	target := strings.TrimSpace(rawOrPath)
	if target == "" || strings.HasPrefix(target, "#") || strings.Contains(target, "\\") {
		return ""
	}
	lower := strings.ToLower(target)
	for _, scheme := range []string{"http://", "https://", "mailto:", "tel:", "data:", "file:"} {
		if strings.HasPrefix(lower, scheme) {
			return ""
		}
	}
	if idx := strings.IndexAny(target, "#?"); idx >= 0 {
		target = strings.TrimSpace(target[:idx])
	}
	target = strings.TrimRight(target, "/")
	if target == "" || target == "." || target == ".." {
		return ""
	}
	base := strings.ToLower(path.Base(target))
	for {
		switch {
		case strings.HasSuffix(base, ".md"):
			base = strings.TrimSuffix(base, ".md")
		case strings.HasSuffix(base, ".txt"):
			base = strings.TrimSuffix(base, ".txt")
		default:
			if base == "" || base == "." || base == ".." {
				return ""
			}
			return base
		}
	}
}

// ChangedPathMatchKeys returns the canonical sorted deduplicated set of
// LinkMatchKey values that any raw link resolving to sourceKey (via relative
// path, root path, extension inference, or unique-basename WikiLink) must
// share.
func ChangedPathMatchKeys(sourceKey string) []string {
	set := make(map[string]struct{}, 2)
	if k := LinkMatchKey(sourceKey); k != "" {
		set[k] = struct{}{}
	}
	if k := LinkMatchKey(SourceKeyStem(sourceKey)); k != "" {
		set[k] = struct{}{}
	}
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// BuildUniqueBasenameIndex returns the set of all known canonical source paths
// and the map of lowercase filename stems that map unambiguously to a single
// source path (used for bare WikiLink resolution).
func BuildUniqueBasenameIndex(sourcePaths []string) (map[string]struct{}, map[string]string) {
	known := make(map[string]struct{}, len(sourcePaths))
	stemCounts := make(map[string]int, len(sourcePaths))
	stemPaths := make(map[string]string, len(sourcePaths))
	for _, p := range sourcePaths {
		known[p] = struct{}{}
		stem := SourceKeyStem(p)
		stemCounts[stem]++
		stemPaths[stem] = p
	}
	unique := make(map[string]string, len(stemPaths))
	for stem, count := range stemCounts {
		if count == 1 {
			unique[stem] = stemPaths[stem]
		}
	}
	return known, unique
}

// ResolveSourceLink resolves a raw Markdown/WikiLink/frontmatter target against
// knownPaths (canonical "sources/..." keys) and uniqueBasenames. Self-links and
// external URLs are rejected cleanly.
func ResolveSourceLink(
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

// CollectChunkCrossDocLinks resolves document-level frontmatter edges and
// chunk-local inline Markdown/WikiLinks into sorted unique CrossLinks.
func CollectChunkCrossDocLinks(
	currentSourcePath string,
	fm Frontmatter,
	chunkText string,
	knownPaths map[string]struct{},
	uniqueBasenames map[string]string,
) []CrossLink {
	seen := make(map[CrossLink]struct{})
	add := func(pred protocol.ClaimPredicateSourceKey, rawTarget string) {
		target, ok := ResolveSourceLink(currentSourcePath, rawTarget, knownPaths, uniqueBasenames)
		if !ok {
			return
		}
		seen[CrossLink{Predicate: pred, TargetPath: target}] = struct{}{}
	}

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
	for _, target := range ExtractInlineLinks(chunkText) {
		add(protocol.ClaimPredicateRelatedTo, target)
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]CrossLink, 0, len(seen))
	for link := range seen {
		out = append(out, link)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Predicate != out[j].Predicate {
			return out[i].Predicate < out[j].Predicate
		}
		return out[i].TargetPath < out[j].TargetPath
	})
	return out
}
