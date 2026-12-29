package hybrid

import (
	"math"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/zzqDeco/knote/internal/protocol"
)

const (
	// Mode identifies the pure-Go hybrid primitive backend in primitive results.
	Mode = "hybrid"

	bm25K1               = 1.2
	bm25PlusDelta        = 0.25
	bm25ScoreSaturationK = 4.0

	l2RescoreWindow       = 48
	l2MaxBodyScanBytes    = 8192
	l2MaxPhraseBonus      = 0.28
	l2MaxProximitySpan    = 48
	l2MaxOccPerTerm       = 6
	anchorMissingPenalty  = 0.42
	anchorMaxBoost        = 0.20
	coordBaseFactor       = 0.65
	coordCoverageWeight   = 0.35
)

var (
	bm25FieldWeights = [numBM25Fields]float64{3.2, 2.6, 2.2, 1.0} // title, slug, heading, body
	bm25FieldB       = [numBM25Fields]float64{0.30, 0.20, 0.35, 0.75}

	rawDocCrowdingDecay        = [4]float64{1.00, 0.55, 0.32, 0.20}
	postFusionDocCrowdingDecay = [4]float64{1.00, 0.80, 0.65, 0.52}
)

type claimRow struct {
	ClaimResourceID          protocol.ResourceID
	SubjectResourceID        protocol.ResourceID
	PredicateKey             protocol.ClaimPredicateKey
	ObjectResourceID         protocol.ResourceID
	SourceDocumentResourceID protocol.ResourceID
	Derivation               protocol.DerivationMode
}

// scoreScopedBM25 executes the full 4-stage pure-Go lexical pipeline strictly
// inside allowedIDs:
//   Stage 0: Query Understanding (bilingual stopwords, term kinds, clauses)
//   Stage 1: Per-Field BM25F+ with pre-authorized Document-level IDF,
//            Anchor Soft-AND, and unified minimum_should_match coverage gating
//   Stage 2: L2 in-memory phrase & proximity window rescoring on Top-48
//   Stage 3: Unbounded multi-chunk corroboration, per-document crowding decay,
//            and strictly monotonic normalization into (0, 1).
func scoreScopedBM25(
	query string,
	allowedIDs []protocol.ResourceID,
	docs map[protocol.ResourceID]tokenizedDoc,
	postings map[string][]protocol.ResourceID,
	baseResources map[protocol.ResourceID]baseResourceEntry,
	textByID map[protocol.ResourceID]string,
) map[protocol.ResourceID]float64 {
	plan := analyzeQuery(query)
	if len(plan.terms) == 0 || len(allowedIDs) == 0 {
		return nil
	}

	docKeyOf := func(id protocol.ResourceID) protocol.ResourceID {
		if base, ok := baseResources[id]; ok && base.DocID != "" {
			return base.DocID
		}
		return id
	}

	allowedSet := make(map[protocol.ResourceID]struct{}, len(allowedIDs))
	allowedDocs := make(map[protocol.ResourceID]struct{}, len(allowedIDs))
	var (
		fieldLenSums   [numBM25Fields]int
		fieldDocCounts [numBM25Fields]int
		totalTokens    int
	)
	for _, id := range allowedIDs {
		allowedSet[id] = struct{}{}
		allowedDocs[docKeyOf(id)] = struct{}{}
		td := docs[id]
		totalTokens += td.totalLen
		for f := 0; f < numBM25Fields; f++ {
			if td.fieldLen[f] > 0 {
				fieldLenSums[f] += td.fieldLen[f]
				fieldDocCounts[f]++
			}
		}
	}
	if totalTokens == 0 {
		return nil
	}

	var avgFieldLen [numBM25Fields]float64
	for f := 0; f < numBM25Fields; f++ {
		if fieldDocCounts[f] > 0 {
			avgFieldLen[f] = float64(fieldLenSums[f]) / float64(fieldDocCounts[f])
		} else {
			avgFieldLen[f] = 1.0
		}
	}

	allowedDocCount := len(allowedDocs)
	if allowedDocCount < 1 {
		allowedDocCount = 1
	}
	maxDocIDF := math.Log(1.0 + (float64(allowedDocCount)+0.5)/0.5)

	type termEval struct {
		spec    analyzedQueryTerm
		matched []protocol.ResourceID
		docFreq int
		idf     float64
		anchor  bool
	}
	evals := make([]termEval, 0, len(plan.terms))
	totalContentIDF := 0.0
	maxPresentTermIDF := 0.0
	seenDocScratch := make(map[protocol.ResourceID]struct{})

	for _, qt := range plan.terms {
		posting := postings[qt.term]
		matched := make([]protocol.ResourceID, 0)
		clear(seenDocScratch)
		for _, id := range posting {
			if _, ok := allowedSet[id]; !ok {
				continue
			}
			matched = append(matched, id)
			seenDocScratch[docKeyOf(id)] = struct{}{}
		}
		docFreq := len(seenDocScratch)
		isSubstantive := qt.kind == termKindContentBigram || qt.kind == termKindPrimaryLatin
		if docFreq == 0 {
			if isSubstantive {
				totalContentIDF += qt.baseWeight * maxDocIDF
			}
			continue
		}
		termIDF := math.Log(1.0 + (float64(allowedDocCount)-float64(docFreq)+0.5)/(float64(docFreq)+0.5))
		if isSubstantive {
			totalContentIDF += qt.baseWeight * termIDF
			if termIDF > maxPresentTermIDF {
				maxPresentTermIDF = termIDF
			}
		}
		evals = append(evals, termEval{
			spec:    qt,
			matched: matched,
			docFreq: docFreq,
			idf:     termIDF,
		})
	}
	if len(evals) == 0 {
		return nil
	}

	// Identify active corpus anchor terms (rare entities/identifiers present in
	// the authorized KB) when corpus statistics are meaningful (>= 5 docs).
	totalActiveAnchors := 0
	if allowedDocCount >= 5 && plan.substantiveCount >= 2 {
		anchorDocLimit := allowedDocCount / 8
		if anchorDocLimit < 2 {
			anchorDocLimit = 2
		}
		for i := range evals {
			ev := &evals[i]
			switch ev.spec.kind {
			case termKindPrimaryLatin:
				if len(ev.spec.term) >= 3 && ev.docFreq <= anchorDocLimit {
					ev.anchor = true
					totalActiveAnchors++
				}
			case termKindContentBigram:
				if ev.docFreq == 1 && maxPresentTermIDF > 0 && ev.idf >= 0.90*maxPresentTermIDF {
					ev.anchor = true
					totalActiveAnchors++
				}
			}
		}
	}

	rawBM25 := make(map[protocol.ResourceID]float64)
	matchedContentTerms := make(map[protocol.ResourceID]int)
	matchedPrimaryLatins := make(map[protocol.ResourceID]int)
	matchedSubLatins := make(map[protocol.ResourceID]int)
	matchedSubLatinIDF := make(map[protocol.ResourceID]float64)
	matchedContentUnigrams := make(map[protocol.ResourceID]int)
	matchedContentIDF := make(map[protocol.ResourceID]float64)
	matchedAnchors := make(map[protocol.ResourceID]int)

	for _, ev := range evals {
		qt := ev.spec
		for _, id := range ev.matched {
			td := docs[id]
			if td.totalLen == 0 {
				continue
			}
			ftf := td.tf[qt.term]
			var pseudoTF float64
			for f := 0; f < numBM25Fields; f++ {
				c := ftf[f]
				if c == 0 {
					continue
				}
				norm := 1.0 - bm25FieldB[f] + bm25FieldB[f]*(float64(td.fieldLen[f])/avgFieldLen[f])
				if norm < 0.25 {
					norm = 0.25
				}
				pseudoTF += bm25FieldWeights[f] * (float64(c) / norm)
			}
			if pseudoTF <= 0 {
				continue
			}
			rawBM25[id] += qt.baseWeight * ev.idf * ((pseudoTF*(bm25K1+1.0))/(pseudoTF+bm25K1) + bm25PlusDelta)

			switch qt.kind {
			case termKindContentBigram:
				matchedContentTerms[id]++
				matchedContentIDF[id] += qt.baseWeight * ev.idf
			case termKindPrimaryLatin:
				matchedContentTerms[id]++
				matchedPrimaryLatins[id]++
				matchedContentIDF[id] += qt.baseWeight * ev.idf
			case termKindSubLatin:
				matchedSubLatins[id]++
				matchedSubLatinIDF[id] += qt.baseWeight * ev.idf
			case termKindContentUnigram:
				matchedContentUnigrams[id]++
			}
			if ev.anchor {
				matchedAnchors[id]++
			}
		}
	}
	if len(rawBM25) == 0 {
		return nil
	}

	// Stage 1b: Unified bilingual minimum_should_match gate + Coord & Anchor Soft-AND.
	l1Raw := make(map[protocol.ResourceID]float64, len(rawBM25))
	for id, raw := range rawBM25 {
		if raw <= 0 {
			continue
		}
		effectiveContentIDF := matchedContentIDF[id]
		effectiveMatched := matchedContentTerms[id]
		if matchedPrimaryLatins[id] == 0 && matchedSubLatins[id] > 0 {
			effectiveContentIDF += matchedSubLatinIDF[id]
			effectiveMatched += matchedSubLatins[id]
		}
		coverage := 1.0
		if totalContentIDF > 0 {
			coverage = effectiveContentIDF / totalContentIDF
			if coverage > 1.0 {
				coverage = 1.0
			}
		}

		// Unified language-agnostic out-of-domain rejection gate.
		if plan.substantiveCount == 0 {
			if matchedContentUnigrams[id] == 0 {
				continue
			}
		} else {
			if plan.substantiveCount >= 2 && effectiveMatched == 0 {
				continue
			}
			// Long CJK queries without a primary Latin identifier match always enforce
			// >= 2 substantive hits and >= 22% IDF coverage regardless of corpus size.
			if plan.contentBigramCount >= 5 && matchedPrimaryLatins[id] == 0 {
				if effectiveMatched < 2 || coverage < 0.22 {
					continue
				}
			} else if allowedDocCount >= 5 {
				// On multi-document corpora (>= 5 authorized docs), enforce bilingual
				// minimum_should_match IDF coverage on English and mixed queries too.
				// Pure space-delimited Latin queries have no sliding-bigram boundary
				// dilution, so >= 4-word pure-Latin queries require higher IDF coverage.
				if plan.contentBigramCount == 0 && plan.primaryLatinCount >= 4 {
					if effectiveMatched < 2 || coverage < 0.35 {
						continue
					}
				} else {
					if (plan.substantiveCount == 3 || plan.substantiveCount == 4) &&
						matchedAnchors[id] == 0 && coverage < 0.22 {
						continue
					}
					if plan.substantiveCount >= 5 {
						if matchedAnchors[id] > 0 {
							if coverage < 0.15 {
								continue
							}
						} else if effectiveMatched < 2 || coverage < 0.22 {
							continue
						}
					}
				}
			}
		}

		coordFactor := coordBaseFactor + coordCoverageWeight*coverage
		anchorFactor := 1.0
		if totalActiveAnchors > 0 {
			if matchedAnchors[id] > 0 {
				anchorFactor = 1.0 + anchorMaxBoost*(float64(matchedAnchors[id])/float64(totalActiveAnchors))
			} else {
				anchorFactor = anchorMissingPenalty
			}
		}
		l1Raw[id] = raw * coordFactor * anchorFactor
	}
	if len(l1Raw) == 0 {
		return nil
	}

	// Stage 2: L2 in-memory phrase & proximity window rescoring on Top-48.
	if len(plan.phrases) > 0 || len(plan.proximityTerms) >= 2 {
		rescoreTopPhraseProximity(plan, l1Raw, baseResources, textByID)
	}

	// Stage 3: Unbounded multi-chunk corroboration + per-document crowding decay
	// before strictly monotonic saturation into (0, 1).
	l3Raw := applyDocumentCorroborationRaw(allowedIDs, baseResources, l1Raw)
	l3Raw = applyPerDocCrowding(allowedIDs, baseResources, l3Raw, rawDocCrowdingDecay)

	scores := make(map[protocol.ResourceID]float64, len(l3Raw))
	for id, raw := range l3Raw {
		if raw <= 0 {
			continue
		}
		scores[id] = raw / (raw + bm25ScoreSaturationK)
	}
	if len(scores) == 0 {
		return nil
	}
	return scores
}

func rescoreTopPhraseProximity(
	plan queryPlan,
	rawScores map[protocol.ResourceID]float64,
	baseResources map[protocol.ResourceID]baseResourceEntry,
	textByID map[protocol.ResourceID]string,
) {
	type scoredID struct {
		id  protocol.ResourceID
		raw float64
	}
	ranked := make([]scoredID, 0, len(rawScores))
	for id, sc := range rawScores {
		if sc > 0 {
			ranked = append(ranked, scoredID{id: id, raw: sc})
		}
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].raw != ranked[j].raw {
			return ranked[i].raw > ranked[j].raw
		}
		return ranked[i].id < ranked[j].id
	})
	if len(ranked) > l2RescoreWindow {
		ranked = ranked[:l2RescoreWindow]
	}

	for _, cand := range ranked {
		base := baseResources[cand.id]
		header := strings.ToLower(strings.TrimSpace(base.Title + " " + base.HeadingPath + " " + extractSourceSlugText(base.SourceKey)))
		bodyRaw := textByID[cand.id]
		if len(bodyRaw) > l2MaxBodyScanBytes {
			bodyRaw = truncateUTF8Bytes(bodyRaw, l2MaxBodyScanBytes)
		}
		body := strings.ToLower(bodyRaw)

		phraseBonus := 0.0
		for _, ph := range plan.phrases {
			if header != "" && strings.Contains(header, ph) {
				phraseBonus += 0.14
			} else if body != "" && strings.Contains(body, ph) {
				phraseBonus += 0.07
			}
			if phraseBonus >= l2MaxPhraseBonus {
				phraseBonus = l2MaxPhraseBonus
				break
			}
		}

		proxBonus := 0.0
		if len(plan.proximityTerms) >= 2 {
			combined := body
			if header != "" {
				if combined != "" {
					combined = header + "\n" + combined
				} else {
					combined = header
				}
			}
			if span, ok := minProximitySpanRunes(combined, plan.proximityTerms); ok && span <= l2MaxProximitySpan {
				proxBonus = 0.10 * (1.0 - float64(span)/64.0)
			}
		}

		if totalBonus := phraseBonus + proxBonus; totalBonus > 0 {
			rawScores[cand.id] = cand.raw * (1.0 + totalBonus)
		}
	}
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func minProximitySpanRunes(text string, terms []string) (int, bool) {
	if text == "" || len(terms) < 2 {
		return 0, false
	}
	type occurrence struct {
		pos     int
		termIdx int
	}
	var occs []occurrence
	distinctFound := 0
	for idx, term := range terms {
		if term == "" {
			continue
		}
		offset := 0
		foundForTerm := 0
		for foundForTerm < l2MaxOccPerTerm && offset < len(text) {
			rel := strings.Index(text[offset:], term)
			if rel < 0 {
				break
			}
			pos := offset + rel
			occs = append(occs, occurrence{pos: pos, termIdx: idx})
			foundForTerm++
			offset = pos + len(term)
		}
		if foundForTerm > 0 {
			distinctFound++
		}
	}
	if distinctFound < 2 {
		return 0, false
	}
	sort.Slice(occs, func(i, j int) bool {
		if occs[i].pos != occs[j].pos {
			return occs[i].pos < occs[j].pos
		}
		return occs[i].termIdx < occs[j].termIdx
	})

	bestSpan := l2MaxProximitySpan + 1
	found := false
	for i := 0; i+1 < len(occs); i++ {
		if occs[i].termIdx == occs[i+1].termIdx {
			continue
		}
		span := utf8.RuneCountInString(text[occs[i].pos:occs[i+1].pos])
		if span < bestSpan {
			bestSpan = span
			found = true
			if bestSpan == 0 {
				break
			}
		}
	}
	return bestSpan, found
}

func applyDocumentCorroborationRaw(
	allowedIDs []protocol.ResourceID,
	baseResources map[protocol.ResourceID]baseResourceEntry,
	rawScores map[protocol.ResourceID]float64,
) map[protocol.ResourceID]float64 {
	if len(rawScores) < 2 || len(baseResources) == 0 {
		return rawScores
	}
	type docUnitScore struct {
		id    protocol.ResourceID
		score float64
	}
	type docUnitKey struct {
		docID protocol.ResourceID
		rtype protocol.ResourceType
	}
	unitsByDoc := make(map[docUnitKey][]docUnitScore)
	docContainerIDs := make(map[protocol.ResourceID][]protocol.ResourceID)
	for _, id := range allowedIDs {
		sc := rawScores[id]
		if sc <= 0 {
			continue
		}
		base, ok := baseResources[id]
		if !ok || base.DocID == "" {
			continue
		}
		if base.Type == protocol.ResourceDocument || base.IsDocEntity {
			docContainerIDs[base.DocID] = append(docContainerIDs[base.DocID], id)
			continue
		}
		if base.Type == protocol.ResourceChunk || base.Type == protocol.ResourceEntity {
			k := docUnitKey{docID: base.DocID, rtype: base.Type}
			unitsByDoc[k] = append(unitsByDoc[k], docUnitScore{id: id, score: sc})
		}
	}

	var adjusted map[protocol.ResourceID]float64
	ensureAdjusted := func() map[protocol.ResourceID]float64 {
		if adjusted == nil {
			adjusted = make(map[protocol.ResourceID]float64, len(rawScores))
			for k, v := range rawScores {
				adjusted[k] = v
			}
		}
		return adjusted
	}

	docBonus := make(map[protocol.ResourceID]float64)
	for k, units := range unitsByDoc {
		if len(units) < 2 {
			continue
		}
		sort.Slice(units, func(i, j int) bool {
			if units[i].score != units[j].score {
				return units[i].score > units[j].score
			}
			return units[i].id < units[j].id
		})
		bonus := 0.12 * units[1].score
		if len(units) >= 3 {
			bonus += 0.06 * units[2].score
		}
		if bonus <= 0 {
			continue
		}
		out := ensureAdjusted()
		out[units[0].id] = units[0].score + bonus
		if bonus > docBonus[k.docID] {
			docBonus[k.docID] = bonus
		}
	}
	if adjusted == nil {
		return rawScores
	}
	for docID, bonus := range docBonus {
		for _, containerID := range docContainerIDs[docID] {
			if prev := adjusted[containerID]; prev > 0 {
				adjusted[containerID] = prev + bonus
			}
		}
	}
	return adjusted
}

func applyPerDocCrowding(
	allowedIDs []protocol.ResourceID,
	baseResources map[protocol.ResourceID]baseResourceEntry,
	scores map[protocol.ResourceID]float64,
	decayCurve [4]float64,
) map[protocol.ResourceID]float64 {
	if len(scores) < 2 || len(baseResources) == 0 {
		return scores
	}
	type scoredID struct {
		id    protocol.ResourceID
		score float64
	}
	ranked := make([]scoredID, 0, len(scores))
	for _, id := range allowedIDs {
		if sc := scores[id]; sc > 0 {
			ranked = append(ranked, scoredID{id: id, score: sc})
		}
	}
	if len(ranked) < 2 {
		return scores
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].score != ranked[j].score {
			return ranked[i].score > ranked[j].score
		}
		return ranked[i].id < ranked[j].id
	})

	type crowdingKey struct {
		docID protocol.ResourceID
		rtype protocol.ResourceType
	}
	seenPerDoc := make(map[crowdingKey]int, len(ranked))
	adjusted := make(map[protocol.ResourceID]float64, len(ranked))
	for _, item := range ranked {
		sc := item.score
		if base, ok := baseResources[item.id]; ok && base.DocID != "" {
			key := crowdingKey{docID: base.DocID, rtype: base.Type}
			occ := seenPerDoc[key]
			seenPerDoc[key] = occ + 1
			if occ > 0 {
				idx := occ
				if idx >= len(decayCurve) {
					idx = len(decayCurve) - 1
				}
				sc *= decayCurve[idx]
			}
		}
		adjusted[item.id] = sc
	}
	return adjusted
}

func classifyQueryTerm(term string) (isCJKUnigram, isCJKBigram, isLatin bool) {
	var runes [3]rune
	n := 0
	for _, r := range term {
		if n < 3 {
			runes[n] = r
		}
		n++
	}
	if n == 1 && unicode.Is(unicode.Han, runes[0]) {
		return true, false, false
	}
	if n == 2 && unicode.Is(unicode.Han, runes[0]) && unicode.Is(unicode.Han, runes[1]) {
		return false, true, false
	}
	return false, false, true
}

func claimMatchesFilters(claim claimRow, filters []protocol.GraphFilter) bool {
	for _, filter := range filters {
		switch filter.Kind {
		case protocol.GraphFilterDerivationIn:
			if !containsDerivation(filter.Derivations, claim.Derivation) {
				return false
			}
		case protocol.GraphFilterClaimIDIn:
			if !containsResourceID(filter.ResourceIDs, claim.ClaimResourceID) {
				return false
			}
		case protocol.GraphFilterObjectIDIn:
			if !containsResourceID(filter.ResourceIDs, claim.ObjectResourceID) {
				return false
			}
		case protocol.GraphFilterSourceDocumentIDIn:
			if !containsResourceID(filter.ResourceIDs, claim.SourceDocumentResourceID) {
				return false
			}
		case protocol.GraphFilterSubjectIDIn:
			if !containsResourceID(filter.ResourceIDs, claim.SubjectResourceID) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func compareClaimRows(left, right claimRow, order []protocol.GraphOrder) int {
	for _, item := range order {
		var lVal, rVal string
		switch item.Key {
		case protocol.GraphSortClaimID:
			lVal, rVal = string(left.ClaimResourceID), string(right.ClaimResourceID)
		case protocol.GraphSortObjectID:
			lVal, rVal = string(left.ObjectResourceID), string(right.ObjectResourceID)
		case protocol.GraphSortPredicateKey:
			lVal, rVal = string(left.PredicateKey), string(right.PredicateKey)
		case protocol.GraphSortSourceDocumentID:
			lVal, rVal = string(left.SourceDocumentResourceID), string(right.SourceDocumentResourceID)
		case protocol.GraphSortSubjectID:
			lVal, rVal = string(left.SubjectResourceID), string(right.SubjectResourceID)
		}
		if lVal == rVal {
			continue
		}
		cmp := -1
		if lVal > rVal {
			cmp = 1
		}
		if item.Direction == protocol.GraphSortDescending {
			cmp = -cmp
		}
		return cmp
	}
	return 0
}

func containsDerivation(list []protocol.DerivationMode, target protocol.DerivationMode) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func containsResourceID(list []protocol.ResourceID, target protocol.ResourceID) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}
