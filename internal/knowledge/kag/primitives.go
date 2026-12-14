package kag

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/zzqDeco/knote/internal/knowledge/primitive"
)

const (
	ErrorCodeUnsupportedPrimitive     = primitive.ErrorCodeUnsupportedPrimitive
	ErrorCodeInvalidGraphBinding      = primitive.ErrorCodeInvalidGraphBinding
	ErrorCodePrimitiveUnavailable     = primitive.ErrorCodePrimitiveUnavailable
	ErrorCodeInvalidPrimitiveResponse = primitive.ErrorCodeInvalidPrimitiveResponse
	maxPrimitiveItems                 = primitive.MaxPrimitiveItems
	MaxRetrieveAllowedResources       = primitive.MaxRetrieveAllowedResources
)

var (
	ErrUnsupportedPrimitive     = primitive.ErrUnsupportedPrimitive
	ErrInvalidGraphBinding      = primitive.ErrInvalidGraphBinding
	ErrPrimitiveUnavailable     = primitive.ErrPrimitiveUnavailable
	ErrInvalidPrimitiveResponse = primitive.ErrInvalidPrimitiveResponse
)

const (
	ExpandPhaseEntityToClaim = primitive.ExpandPhaseEntityToClaim
	ExpandPhaseClaimToObject = primitive.ExpandPhaseClaimToObject
)

// PrimitiveBackend aliases the neutral primitive.Backend contract kept for KAG
// adapter compatibility.
type (
	PrimitiveBackend         = primitive.Backend
	CandidateHandle          = primitive.CandidateHandle
	DiscoverRequest          = primitive.DiscoverRequest
	DiscoverResult           = primitive.DiscoverResult
	RetrieveRequest          = primitive.RetrieveRequest
	RetrieveResult           = primitive.RetrieveResult
	ExpandPhase              = primitive.ExpandPhase
	ExpandRequest            = primitive.ExpandRequest
	ExpansionHandle          = primitive.ExpansionHandle
	ExpandResult             = primitive.ExpandResult
	AuthorizedEvidence       = primitive.AuthorizedEvidence
	GeneratePathClaimBinding = primitive.GeneratePathClaimBinding
	GeneratePath             = primitive.GeneratePath
	GenerateRequest          = primitive.GenerateRequest
	CitationHandle           = primitive.CitationHandle
	GenerationTrace          = primitive.GenerationTrace
	GenerateResult           = primitive.GenerateResult
)

func (c Client) Discover(ctx context.Context, req primitive.DiscoverRequest) (primitive.DiscoverResult, error) {
	if err := req.Validate(); err != nil {
		return primitive.DiscoverResult{}, err
	}
	params, err := structParams(req)
	if err != nil {
		return primitive.DiscoverResult{}, err
	}
	response, err := c.call(ctx, "kag.discover", c.params(params))
	if err != nil {
		return primitive.DiscoverResult{}, err
	}
	result, err := decodePrimitive[primitive.DiscoverResult](response)
	if err != nil {
		return primitive.DiscoverResult{}, err
	}
	return result, result.ValidateFor(req)
}

func (c Client) Retrieve(ctx context.Context, req primitive.RetrieveRequest) (primitive.RetrieveResult, error) {
	if err := req.Validate(); err != nil {
		return primitive.RetrieveResult{}, err
	}
	params, err := structParams(req)
	if err != nil {
		return primitive.RetrieveResult{}, err
	}
	response, err := c.call(ctx, "kag.retrieve", c.params(params))
	if err != nil {
		return primitive.RetrieveResult{}, err
	}
	result, err := decodePrimitive[primitive.RetrieveResult](response)
	if err != nil {
		return primitive.RetrieveResult{}, err
	}
	return result, result.ValidateFor(req)
}

func (c Client) Expand(ctx context.Context, req primitive.ExpandRequest) (primitive.ExpandResult, error) {
	if err := req.Validate(); err != nil {
		return primitive.ExpandResult{}, err
	}
	params, err := structParams(req)
	if err != nil {
		return primitive.ExpandResult{}, err
	}
	response, err := c.call(ctx, "kag.expand", c.params(params))
	if err != nil {
		return primitive.ExpandResult{}, err
	}
	result, err := decodePrimitive[primitive.ExpandResult](response)
	if err != nil {
		return primitive.ExpandResult{}, err
	}
	return result, result.ValidateFor(req)
}

func (c Client) Generate(ctx context.Context, req primitive.GenerateRequest) (primitive.GenerateResult, error) {
	if err := req.Validate(); err != nil {
		return primitive.GenerateResult{}, err
	}
	params, err := structParams(req)
	if err != nil {
		return primitive.GenerateResult{}, err
	}
	response, err := c.call(ctx, "kag.generate", c.params(params))
	if err != nil {
		return primitive.GenerateResult{}, err
	}
	result, err := decodePrimitive[primitive.GenerateResult](response)
	if err != nil {
		return primitive.GenerateResult{}, err
	}
	return result, result.ValidateFor(req)
}

type primitiveResponse[T any] struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Message string `json:"message,omitempty"`
	Data    T      `json:"data"`
}

func decodePrimitive[T any](response Response) (T, error) {
	var value T
	if response.Type != "result" {
		return value, fmt.Errorf("primitive response must be a result frame")
	}
	if len(response.raw) > 0 {
		var frame primitiveResponse[T]
		decoder := json.NewDecoder(bytes.NewReader(response.raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&frame); err != nil {
			return value, err
		}
		if err := requireJSONEOF(decoder); err != nil {
			return value, err
		}
		if frame.Type != "result" {
			return value, fmt.Errorf("primitive response must be a result frame")
		}
		if frame.Message != "" {
			return value, fmt.Errorf("primitive result frame contains a non-empty message")
		}
		return frame.Data, nil
	}
	if response.Code != "" || response.Message != "" || response.Error != "" {
		return value, fmt.Errorf("primitive result frame contains non-data fields")
	}
	data, err := json.Marshal(response.Data)
	if err != nil {
		return value, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return value, err
	}
	if err := requireJSONEOF(decoder); err != nil {
		return value, err
	}
	return value, nil
}

func requireJSONEOF(decoder *json.Decoder) error {
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return fmt.Errorf("primitive response contains trailing JSON")
		}
		return err
	}
	return nil
}

func structParams(value any) (map[string]any, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var params map[string]any
	if err := json.Unmarshal(data, &params); err != nil {
		return nil, err
	}
	return params, nil
}

var _ primitive.Backend = Client{}
