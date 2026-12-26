package hybrid

import (
	"math"

	"github.com/zzqDeco/knote/internal/protocol"
)

const (
	// Mode identifies the pure-Go hybrid primitive backend in primitive results.
	Mode = "hybrid"

	bm25K1 = 1.2
	bm25B  = 0.75
)

type claimRow struct {
	ClaimResourceID          protocol.ResourceID
	SubjectResourceID        protocol.ResourceID
	PredicateKey             protocol.ClaimPredicateKey
	ObjectResourceID         protocol.ResourceID
	SourceDocumentResourceID protocol.ResourceID
	Derivation               protocol.DerivationMode
}

func scoreScopedBM25(
	query string,
	allowedIDs []protocol.ResourceID,
	docs map[protocol.ResourceID]tokenizedDoc,
	postings map[string][]protocol.ResourceID,
) map[protocol.ResourceID]float64 {
	qTerms := uniqueQueryTerms(query)
	if len(qTerms) == 0 || len(allowedIDs) == 0 {
		return nil
	}

	docCount := len(allowedIDs)
	allowedSet := make(map[protocol.ResourceID]struct{}, docCount)
	totalLen := 0
	for _, id := range allowedIDs {
		allowedSet[id] = struct{}{}
		totalLen += docs[id].length
	}
	if totalLen == 0 {
		return nil
	}
	avgdl := float64(totalLen) / float64(docCount)

	rawScores := make(map[protocol.ResourceID]float64)
	matched := make([]protocol.ResourceID, 0)
	for _, term := range qTerms {
		posting := postings[term]
		if len(posting) == 0 {
			continue
		}
		matched = matched[:0]
		for _, id := range posting {
			if _, ok := allowedSet[id]; ok {
				matched = append(matched, id)
			}
		}
		freq := len(matched)
		if freq == 0 {
			continue
		}
		termIDF := math.Log(1.0 + (float64(docCount)-float64(freq)+0.5)/(float64(freq)+0.5))
		for _, id := range matched {
			doc := docs[id]
			if doc.length == 0 {
				continue
			}
			tf := doc.tf[term]
			if tf == 0 {
				continue
			}
			lengthNorm := bm25K1 * (1.0 - bm25B + bm25B*(float64(doc.length)/avgdl))
			tfFloat := float64(tf)
			rawScores[id] += termIDF * (tfFloat * (bm25K1 + 1.0)) / (tfFloat + lengthNorm)
		}
	}
	if len(rawScores) == 0 {
		return nil
	}

	scores := make(map[protocol.ResourceID]float64, len(rawScores))
	for id, raw := range rawScores {
		if raw > 0 {
			scores[id] = raw / (raw + 1.0)
		}
	}
	if len(scores) == 0 {
		return nil
	}
	return scores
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
