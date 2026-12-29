package hybrid

import (
	"strings"
	"unicode"
)

type queryTermKind uint8

const (
	termKindPrimaryLatin queryTermKind = iota
	termKindContentBigram
	termKindSubLatin
	termKindContentUnigram
	termKindStop
)

const (
	maxQueryPhrases        = 8
	maxQueryProximityTerms = 8

	stopTermWeight        = 0.15
	cjkUnigramWeight      = 0.18
	latinSubTokenWeight   = 0.45
	mixedLatinBoostWeight = 1.60
)

type analyzedQueryTerm struct {
	term       string
	kind       queryTermKind
	baseWeight float64
}

type queryPlan struct {
	raw                 string
	terms               []analyzedQueryTerm
	phrases             []string
	proximityTerms      []string
	contentBigramCount  int
	primaryLatinCount   int
	substantiveCount    int
	contentUnigramCount int
}

func isCJKFunctionRune(r rune) bool {
	switch r {
	case '的', '了', '着', '过', '在', '是', '有', '没', '不',
		'和', '与', '或', '及', '对', '把', '被', '让', '给',
		'从', '向', '到', '于', '为', '以', '将', '能', '可',
		'会', '要', '就', '都', '也', '还', '又', '很', '更',
		'最', '这', '那', '哪', '什', '么', '怎', '样', '如',
		'何', '吗', '呢', '吧', '啊', '时', '做', '中', '上',
		'下', '里':
		return true
	default:
		return false
	}
}

func isCJKStopBigram(term string) bool {
	var runes [3]rune
	n := 0
	for _, r := range term {
		if n < 3 {
			runes[n] = r
		}
		n++
	}
	if n != 2 || !unicode.Is(unicode.Han, runes[0]) || !unicode.Is(unicode.Han, runes[1]) {
		return false
	}
	return isCJKFunctionRune(runes[0]) || isCJKFunctionRune(runes[1])
}

func isEnglishStopword(term string) bool {
	switch term {
	case "a", "an", "the", "and", "or", "but", "if",
		"in", "on", "at", "to", "for", "of", "with", "without",
		"by", "from", "as", "into", "about", "through", "over",
		"after", "before", "between", "under",
		"is", "are", "was", "were", "be", "been", "being",
		"do", "does", "did", "doing", "have", "has", "had", "having",
		"can", "could", "will", "would", "shall", "should", "may", "might", "must",
		"how", "what", "when", "where", "who", "whom", "which", "why",
		"this", "that", "these", "those", "it", "its",
		"we", "our", "you", "your", "they", "their", "them",
		"he", "she", "his", "her",
		"not", "no", "so", "than", "too", "very", "just", "also":
		return true
	default:
		return false
	}
}

func analyzeQuery(query string) queryPlan {
	qTerms := uniqueStructuredQueryTerms(query)
	if len(qTerms) == 0 {
		return queryPlan{raw: query}
	}

	var (
		hasAnyBigram       bool
		primaryLatinCount  int
		contentBigramCount int
		contentUnigramCnt  int
	)
	for _, qt := range qTerms {
		isUnigram, isBigram, isLatin := classifyQueryTerm(qt.term)
		switch {
		case isBigram:
			hasAnyBigram = true
			if !isCJKStopBigram(qt.term) {
				contentBigramCount++
			}
		case isLatin && !qt.isSubToken:
			if !isEnglishStopword(qt.term) {
				primaryLatinCount++
			}
		case isUnigram:
			for _, r := range qt.term {
				if !isCJKFunctionRune(r) {
					contentUnigramCnt++
				}
				break
			}
		}
	}

	hasMultiChar := hasAnyBigram || primaryLatinCount > 0
	isMixedCJKLatin := hasAnyBigram && primaryLatinCount > 0

	terms := make([]analyzedQueryTerm, 0, len(qTerms))
	proxTerms := make([]string, 0, maxQueryProximityTerms)
	proxSeen := make(map[string]struct{}, maxQueryProximityTerms)
	addProx := func(t string) {
		if len(proxTerms) >= maxQueryProximityTerms {
			return
		}
		if _, exists := proxSeen[t]; exists {
			return
		}
		proxSeen[t] = struct{}{}
		proxTerms = append(proxTerms, t)
	}

	for _, qt := range qTerms {
		isUnigram, isBigram, isLatin := classifyQueryTerm(qt.term)
		var (
			kind   queryTermKind
			weight float64
		)
		switch {
		case isLatin:
			if isEnglishStopword(qt.term) {
				kind = termKindStop
				weight = stopTermWeight
			} else if qt.isSubToken {
				kind = termKindSubLatin
				weight = latinSubTokenWeight
			} else {
				kind = termKindPrimaryLatin
				weight = 1.0
				if isMixedCJKLatin && len(qt.term) >= 3 {
					weight = mixedLatinBoostWeight
				}
				addProx(qt.term)
			}
		case isBigram:
			if isCJKStopBigram(qt.term) {
				kind = termKindStop
				weight = stopTermWeight
			} else {
				kind = termKindContentBigram
				weight = 1.0
				addProx(qt.term)
			}
		case isUnigram:
			isFunc := false
			for _, r := range qt.term {
				isFunc = isCJKFunctionRune(r)
				break
			}
			if isFunc {
				kind = termKindStop
				weight = stopTermWeight
			} else {
				kind = termKindContentUnigram
				if hasMultiChar {
					weight = cjkUnigramWeight
				} else {
					weight = 1.0
				}
			}
		}
		terms = append(terms, analyzedQueryTerm{
			term:       qt.term,
			kind:       kind,
			baseWeight: weight,
		})
	}

	return queryPlan{
		raw:                 query,
		terms:               terms,
		phrases:             extractQueryPhrases(query),
		proximityTerms:      proxTerms,
		contentBigramCount:  contentBigramCount,
		primaryLatinCount:   primaryLatinCount,
		substantiveCount:    contentBigramCount + primaryLatinCount,
		contentUnigramCount: contentUnigramCnt,
	}
}

// extractQueryPhrases extracts contiguous substantive Chinese clauses (>= 3 Han
// runes without function particles) and adjacent non-stopword Latin word pairs
// for L2 in-memory phrase rescoring.
func extractQueryPhrases(query string) []string {
	if strings.TrimSpace(query) == "" {
		return nil
	}
	var (
		phrases       []string
		seen          = make(map[string]struct{}, maxQueryPhrases)
		hanRun        []rune
		latinRun      []rune
		prevLatinWord string
		sepBetween    bool
	)
	addPhrase := func(p string) {
		if len(phrases) >= maxQueryPhrases {
			return
		}
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			return
		}
		if _, exists := seen[p]; exists {
			return
		}
		seen[p] = struct{}{}
		phrases = append(phrases, p)
	}
	flushHan := func() {
		if len(hanRun) >= 3 {
			addPhrase(string(hanRun))
		}
		hanRun = hanRun[:0]
	}
	flushLatin := func(resetPrev bool) {
		if len(latinRun) > 0 {
			w := strings.ToLower(string(latinRun))
			latinRun = latinRun[:0]
			if !isEnglishStopword(w) && len(w) >= 2 {
				if prevLatinWord != "" && sepBetween {
					addPhrase(prevLatinWord + " " + w)
				}
				prevLatinWord = w
				sepBetween = false
			} else {
				prevLatinWord = ""
				sepBetween = false
			}
		}
		if resetPrev {
			prevLatinWord = ""
			sepBetween = false
		}
	}

	for _, r := range query {
		switch {
		case unicode.Is(unicode.Han, r):
			flushLatin(true)
			if isCJKFunctionRune(r) {
				flushHan()
			} else {
				hanRun = append(hanRun, r)
			}
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			flushHan()
			latinRun = append(latinRun, r)
		case unicode.IsSpace(r) || r == '-' || r == '_':
			flushHan()
			flushLatin(false)
			if prevLatinWord != "" {
				sepBetween = true
			}
		default:
			flushHan()
			flushLatin(true)
		}
	}
	flushHan()
	flushLatin(true)
	return phrases
}
