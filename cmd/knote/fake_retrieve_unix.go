//go:build !windows

package main

import (
	"context"
	"fmt"
	"io"

	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/knowledge/authorized/fixture"
	"github.com/zzqDeco/knote/internal/protocol"
)

func runFakeRetrieve(query string, topK int, pathPrefix string, includePaths, jsonOut bool, stdout, stderr io.Writer) int {
	principal, err := permissionedFixturePrincipal()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	cache, err := authorized.NewQueryCache(permissionedQueryCacheSize)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	app, err := fixture.NewApplication(fixture.NewFakeBackend(), fixture.ApplicationOptions{
		Cache:            cache,
		RetrieverVersion: permissionedRetrieverVersion,
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	res, err := app.Service.RetrieveEvidence(context.Background(), protocol.QueryRequest{
		Question:      query,
		Authorization: fixture.Authorization(principal, "cli_retrieve"),
		TopK:          topK,
		PathPrefix:    pathPrefix,
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	payload := cliRetrievePayload{
		Mode:                  "evidence_only",
		ProjectionVersion:     res.Evidence.ProjectionVersion,
		VisibilityFingerprint: string(res.Evidence.VisibilityFingerprint),
		EvidencePackage:       res.Evidence,
	}
	if includePaths && len(res.Paths) > 0 {
		payload.Paths = make([]cliGeneratePath, len(res.Paths))
		for i, p := range res.Paths {
			bindings := make([]cliGeneratePathClaimBinding, len(p.ClaimBindings))
			for j, b := range p.ClaimBindings {
				bindings[j] = cliGeneratePathClaimBinding{
					ParentResourceID: b.ParentResourceID,
					ClaimResourceID:  b.ClaimResourceID,
					ObjectResourceID: b.ObjectResourceID,
					PredicateKey:     b.PredicateKey,
				}
			}
			payload.Paths[i] = cliGeneratePath{
				Resources:     p.Resources,
				ClaimBindings: bindings,
			}
		}
	}
	if jsonOut {
		return writeCLIJSON(stdout, stderr, payload)
	}
	fmt.Fprintf(stdout, "projection=%s items=%d\n", payload.ProjectionVersion, len(res.Evidence.Items))
	for _, item := range res.Evidence.Items {
		fmt.Fprintf(stdout, "[%s]%s (%s) %s\n", item.Citation.Handle, formatEvidenceSourceTag(item.Metadata), item.Resource.ResourceID, item.Content)
	}
	for _, item := range res.Evidence.SupportingEvidence {
		fmt.Fprintf(stdout, "supporting [%s]%s (%s) %s\n", item.Citation.Handle, formatEvidenceSourceTag(item.Metadata), item.Resource.ResourceID, item.Content)
	}
	return 0
}
