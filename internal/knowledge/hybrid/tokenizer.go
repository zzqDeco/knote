package hybrid

import (
	"strings"
	"unicode"
)

type tokenizedDoc struct {
	tf     map[string]int
	length int
}

func tokenizeText(text string) tokenizedDoc {
	tokens := extractTokens(text)
	tf := make(map[string]int, len(tokens))
	for _, token := range tokens {
		tf[token]++
	}
	return tokenizedDoc{tf: tf, length: len(tokens)}
}

// extractTokens emits lowercased ASCII/Latin alphanumeric words as well as
// CJK unigrams and contiguous bigrams for Han characters so both English and
// Chinese queries score deterministically without external tokenizers.
func extractTokens(text string) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	var (
		tokens  []string
		latin   []rune
		prevHan rune
		hasHan  bool
	)
	flushLatin := func() {
		if len(latin) > 0 {
			tokens = append(tokens, string(latin))
			latin = latin[:0]
		}
	}
	resetHan := func() {
		prevHan = 0
		hasHan = false
	}

	for _, r := range text {
		switch {
		case unicode.Is(unicode.Han, r):
			flushLatin()
			tokens = append(tokens, string(r))
			if hasHan {
				tokens = append(tokens, string([]rune{prevHan, r}))
			}
			prevHan = r
			hasHan = true
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			resetHan()
			latin = append(latin, unicode.ToLower(r))
		default:
			flushLatin()
			resetHan()
		}
	}
	flushLatin()
	return tokens
}

func uniqueQueryTerms(query string) []string {
	tokens := extractTokens(query)
	if len(tokens) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(tokens))
	unique := make([]string, 0, len(tokens))
	for _, token := range tokens {
		if _, exists := seen[token]; exists {
			continue
		}
		seen[token] = struct{}{}
		unique = append(unique, token)
	}
	return unique
}
