package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zzqDeco/knote/internal/authz"
	"github.com/zzqDeco/knote/internal/catalog"
	"github.com/zzqDeco/knote/internal/repository/local"
)

func runACLCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("acl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	workspaceFlag := fs.String("workspace", ".", "workspace path")
	fileFlag := fs.String("file", "", "declarative ACL policy YAML file (default <workspace>/.knote/acl.yaml)")
	dryRun := fs.Bool("dry-run", false, "compile ACL tuples without writing to OpenFGA")
	full := fs.Bool("full", false, "ignore saved ACL state and perform a full bootstrap write")
	stateFile := fs.String("state-file", "", "ACL reconciliation state file path (default <workspace>/.knote/openfga_acl_state.json)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	fileSet := false
	stateFileSet := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "file":
			fileSet = true
		case "state-file":
			stateFileSet = true
		}
	})
	if fileSet && strings.TrimSpace(*fileFlag) == "" {
		fmt.Fprintln(stderr, "--file cannot be empty")
		return 2
	}
	if stateFileSet && strings.TrimSpace(*stateFile) == "" {
		fmt.Fprintln(stderr, "--state-file cannot be empty")
		return 2
	}

	workspace, err := filepath.Abs(*workspaceFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	aclPath := filepath.Join(workspace, ".knote", "acl.yaml")
	if fileSet {
		aclPath, err = filepath.Abs(strings.TrimSpace(*fileFlag))
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	statePath := filepath.Join(workspace, ".knote", "openfga_acl_state.json")
	if stateFileSet {
		statePath, err = filepath.Abs(strings.TrimSpace(*stateFile))
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}

	policy, err := authz.LoadACLPolicyFile(aclPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	ctx := context.Background()
	store := local.New(workspace)
	projBytes, err := store.ReadCurrentProjection(ctx)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var proj catalog.Projection
	if err := json.Unmarshal(projBytes, &proj); err != nil {
		fmt.Fprintf(stderr, "decode projection: %v\n", err)
		return 1
	}

	compiled, err := authz.CompileACLPolicyTuples(policy, proj)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	var (
		prevState authz.ACLReconcileState
		hasState  bool
	)
	if !*full {
		prevState, hasState, err = authz.LoadACLReconcileState(statePath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}

	var (
		openFGA authz.OpenFGAConfig
		storeID string
		modelID string
	)
	if *dryRun {
		storeID = strings.TrimSpace(os.Getenv(openFGAStoreIDEnv))
		if storeID == "" {
			if hasState {
				storeID = prevState.StoreID
			} else {
				storeID = dryRunPlaceholderULID
			}
		}
		modelID = strings.TrimSpace(os.Getenv(openFGAModelIDEnv))
		if modelID == "" {
			if hasState {
				modelID = prevState.AuthorizationModelID
			} else {
				modelID = dryRunPlaceholderULID
			}
		}
	} else {
		openFGA, err = loadServeOpenFGAConfig()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		storeID = openFGA.StoreID
		modelID = openFGA.AuthorizationModelID
	}

	var prev authz.ACLTupleProjection
	if !*full {
		prev = authz.PreviousACLProjectionForScope(prevState, hasState, storeID, modelID, compiled)
	}
	writeReq, err := authz.PlanACLTupleDelta(storeID, modelID, prev, compiled)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	applied := false
	if !*dryRun {
		authorizer, err := authz.NewOpenFGA(openFGA)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if err := authorizer.ApplyTupleChanges(ctx, writeReq); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		nextState := authz.ACLReconcileState{
			Version:              authz.ACLReconcileStateVersion,
			StoreID:              openFGA.StoreID,
			AuthorizationModelID: openFGA.AuthorizationModelID,
			Projection:           compiled,
			UpdatedAt:            time.Now().UTC(),
		}
		if err := authz.SaveACLReconcileState(statePath, nextState); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		applied = true
	}

	summary := struct {
		ProjectionVersion   string        `json:"projection_version"`
		OrganizationObject  string        `json:"organization_object"`
		KnowledgeBaseObject string        `json:"knowledge_base_object"`
		TupleCount          int           `json:"tuple_count"`
		WritesCount         int           `json:"writes_count"`
		DeletesCount        int           `json:"deletes_count"`
		Applied             bool          `json:"applied"`
		Tuples              []authz.Tuple `json:"tuples,omitempty"`
	}{
		ProjectionVersion:   compiled.ProjectionVersion,
		OrganizationObject:  compiled.OrganizationObject,
		KnowledgeBaseObject: compiled.KnowledgeBaseObject,
		TupleCount:          len(compiled.Tuples),
		WritesCount:         len(writeReq.Writes),
		DeletesCount:        len(writeReq.Deletes),
		Applied:             applied,
	}
	if *jsonOut {
		if *dryRun {
			summary.Tuples = compiled.Tuples
		}
		return writeCLIJSON(stdout, stderr, summary)
	}
	fmt.Fprintf(stdout, "projection=%s org=%s kb=%s tuples=%d writes=%d deletes=%d applied=%t\n",
		summary.ProjectionVersion, summary.OrganizationObject, summary.KnowledgeBaseObject,
		summary.TupleCount, summary.WritesCount, summary.DeletesCount, summary.Applied)
	return 0
}
