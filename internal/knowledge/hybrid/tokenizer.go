package hybrid

import (
	"math"
	"path"
	"strings"
	"unicode"
)

type fieldID uint8

const (
	fieldTitle   fieldID = 0
	fieldSlug    fieldID = 1
	fieldHeading fieldID = 2
	fieldBody    fieldID = 3
	numBM25Fields        = 4
)

type fieldTF [numBM25Fields]uint16

type tokenizedDoc struct {
	tf       map[string]fieldTF
	fieldLen [numBM25Fields]int
	totalLen int
}

type queryTerm struct {
	term       string
	isSubToken bool
}

type fieldInput struct {
	field fieldID
	text  string
}

func tokenizeText(text string) tokenizedDoc {
	return tokenizeFields(fieldInput{field: fieldBody, text: text})
}

func tokenizeFields(inputs ...fieldInput) tokenizedDoc {
	tf := make(map[string]fieldTF)
	var (
		fieldLen [numBM25Fields]int
		totalLen int
	)
	for _, in := range inputs {
		if in.field >= numBM25Fields || strings.TrimSpace(in.text) == "" {
			continue
		}
		terms := extractStructuredTokens(in.text)
		for _, qt := range terms {
			entry := tf[qt.term]
			if entry[in.field] < math.MaxUint16 {
				entry[in.field]++
			}
			tf[qt.term] = entry
			if !qt.isSubToken {
				fieldLen[in.field]++
				totalLen++
			}
		}
	}
	if totalLen == 0 && len(tf) > 0 {
		totalLen = len(tf)
	}
	return tokenizedDoc{
		tf:       tf,
		fieldLen: fieldLen,
		totalLen: totalLen,
	}
}

func extractSourceSlugText(sourceKey string) string {
	base := path.Base(strings.TrimSpace(sourceKey))
	if base == "" || base == "." || base == "/" {
		return ""
	}
	lower := strings.ToLower(base)
	var stem string
	switch {
	case strings.HasSuffix(lower, ".markdown"):
		stem = base[:len(base)-len(".markdown")]
	case strings.HasSuffix(lower, ".md"):
		stem = base[:len(base)-len(".md")]
	default:
		stem = base
	}
	stem = strings.TrimSpace(stem)
	lowerStem := strings.ToLower(stem)
	if lowerStem == "" || lowerStem == "readme" || lowerStem == "index" {
		return ""
	}
	return stem
}

// extractTokens emits lowercased ASCII/Latin alphanumeric words (plus derived
// CamelCase/alphanumeric sub-tokens) as well as CJK unigrams and contiguous
// bigrams for Han characters so both English and Chinese queries score
// deterministically without external tokenizers.
func extractTokens(text string) []string {
	structured := extractStructuredTokens(text)
	if len(structured) == 0 {
		return nil
	}
	out := make([]string, len(structured))
	for i, qt := range structured {
		out[i] = qt.term
	}
	return out
}

func extractStructuredTokens(text string) []queryTerm {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	var (
		tokens   []queryTerm
		rawLatin []rune
		prevHan  rune
		hasHan   bool
	)
	flushLatin := func() {
		if len(rawLatin) == 0 {
			return
		}
		fullRunes := make([]rune, len(rawLatin))
		for i, r := range rawLatin {
			fullRunes[i] = unicode.ToLower(r)
		}
		full := string(fullRunes)
		tokens = append(tokens, queryTerm{term: full, isSubToken: false})

		parts := splitIdentifierParts(rawLatin)
		if len(parts) >= 2 {
			seenSub := make(map[string]struct{}, len(parts)*2)
			seenSub[full] = struct{}{}
			emitSub := func(sub string) {
				if sub == "" {
					return
				}
				if _, dup := seenSub[sub]; dup {
					return
				}
				seenSub[sub] = struct{}{}
				tokens = append(tokens, queryTerm{term: sub, isSubToken: true})
			}
			lowerParts := make([]string, len(parts))
			for i, part := range parts {
				lp := strings.ToLower(string(part))
				lowerParts[i] = lp
				if len(part) >= 2 {
					emitSub(lp)
				}
			}
			// For 3+ part compounds like "CompoNeRF" -> ["Compo", "Ne", "RF"],
			// also emit adjacent 2-part joins (e.g. "nerf") so acronym/mixed-case
			// suffixes match standalone technical terms like "NeRF" or "LoRA".
			if len(lowerParts) >= 3 {
				for i := 0; i+1 < len(lowerParts); i++ {
					joined := lowerParts[i] + lowerParts[i+1]
					if len([]rune(joined)) >= 3 {
						emitSub(joined)
					}
				}
			}
		}
		rawLatin = rawLatin[:0]
	}
	resetHan := func() {
		prevHan = 0
		hasHan = false
	}

	for _, r := range text {
		switch {
		case unicode.Is(unicode.Han, r):
			flushLatin()
			tokens = append(tokens, queryTerm{term: string(r), isSubToken: false})
			if hasHan {
				tokens = append(tokens, queryTerm{term: string([]rune{prevHan, r}), isSubToken: false})
			}
			prevHan = r
			hasHan = true
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			resetHan()
			rawLatin = append(rawLatin, r)
		default:
			flushLatin()
			resetHan()
		}
	}
	flushLatin()
	return tokens
}

func splitIdentifierParts(runes []rune) [][]rune {
	if len(runes) < 2 {
		return [][]rune{runes}
	}
	var parts [][]rune
	start := 0
	for i := 1; i < len(runes); i++ {
		prev := runes[i-1]
		curr := runes[i]
		split := false
		switch {
		case unicode.IsLower(prev) && unicode.IsUpper(curr):
			split = true
		case unicode.IsUpper(prev) && unicode.IsUpper(curr) && i+1 < len(runes) && unicode.IsLower(runes[i+1]):
			split = true
		case unicode.IsLetter(prev) != unicode.IsLetter(curr):
			split = true
		}
		if split {
			parts = append(parts, runes[start:i])
			start = i
		}
	}
	parts = append(parts, runes[start:])
	return parts
}

func uniqueStructuredQueryTerms(query string) []queryTerm {
	tokens := extractStructuredTokens(query)
	if len(tokens) == 0 {
		return nil
	}
	indexByTerm := make(map[string]int, len(tokens))
	unique := make([]queryTerm, 0, len(tokens))
	for _, qt := range tokens {
		if idx, exists := indexByTerm[qt.term]; exists {
			if !qt.isSubToken && unique[idx].isSubToken {
				unique[idx].isSubToken = false
			}
			continue
		}
		indexByTerm[qt.term] = len(unique)
		unique = append(unique, qt)
	}
	return unique
}

func uniqueQueryTerms(query string) []string {
	structured := uniqueStructuredQueryTerms(query)
	if len(structured) == 0 {
		return nil
	}
	out := make([]string, len(structured))
	for i, qt := range structured {
		out[i] = qt.term
	}
	return out
}
