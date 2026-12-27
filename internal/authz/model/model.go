package model

import _ "embed"

// AuthorizationModel is the canonical OpenFGA DSL model deployed for knote decisions.
//
//go:embed authorization.fga
var AuthorizationModel string

// AuthorizationModelJSON is the compiled OpenFGA 1.1 JSON representation of
// AuthorizationModel, used for zero-dependency store/model auto-bootstrap.
//
//go:embed authorization.json
var AuthorizationModelJSON []byte
