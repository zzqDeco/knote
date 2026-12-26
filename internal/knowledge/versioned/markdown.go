package versioned

import (
	"github.com/zzqDeco/knote/internal/markdown"
	"github.com/zzqDeco/knote/internal/protocol"
)

const defaultMarkdownChunkLimit = markdown.DefaultChunkLimit

type docFrontmatter = markdown.Frontmatter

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
	doc := markdown.Parse(raw, sourcePath, limit)
	chunks := make([]chunk, len(doc.Chunks))
	for i, ch := range doc.Chunks {
		chunks[i] = chunk{
			span:        ch.Span,
			lineSpan:    ch.LineSpan,
			headingPath: ch.HeadingPath,
			text:        ch.Text,
		}
	}
	return parsedMarkdownDocument{
		frontmatter: doc.Frontmatter,
		title:       doc.Title,
		chunks:      chunks,
	}
}

func buildUniqueBasenameIndex(sources []loadedSource) (map[string]struct{}, map[string]string) {
	paths := make([]string, len(sources))
	for i, s := range sources {
		paths[i] = s.source.Path
	}
	return markdown.BuildUniqueBasenameIndex(paths)
}

func collectChunkCrossDocLinks(
	currentSourcePath string,
	fm docFrontmatter,
	chunkText string,
	knownPaths map[string]struct{},
	uniqueBasenames map[string]string,
) []crossDocLink {
	links := markdown.CollectChunkCrossDocLinks(currentSourcePath, fm, chunkText, knownPaths, uniqueBasenames)
	if len(links) == 0 {
		return nil
	}
	out := make([]crossDocLink, len(links))
	for i, l := range links {
		out[i] = crossDocLink{predicate: l.Predicate, targetPath: l.TargetPath}
	}
	return out
}
