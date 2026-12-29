package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func runCLI(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printCLIUsage(stdout)
		return 0
	}
	if strings.HasPrefix(args[0], "-") {
		return runRootFlags(args, stdout, stderr)
	}
	switch args[0] {
	case "serve":
		return runServeCommand(args[1:], stdin, stdout, stderr)
	case "doc":
		return runDocCommand(args[1:], stdin, stdout, stderr)
	case "kb":
		return runKBCommand(args[1:], stdout, stderr)
	case "perm":
		return runPermCommand(args[1:], stdout, stderr)
	case "token":
		return runTokenCommand(args[1:], stdout, stderr)
	case "mcp-config":
		return runMCPConfigCommand(args[1:], stdout, stderr)
	case "sync":
		return runSyncCommand(args[1:], stdout, stderr)
	case "pull":
		return runPullCommand(args[1:], stdout, stderr)
	case "retrieve":
		return runRetrieveCommand(args[1:], stdout, stderr)
	case "status":
		return runStatusCommand(args[1:], stdout, stderr)
	case "revoke":
		return runRevokeCommand(args[1:], stdout, stderr)
	case "gc":
		return runGCCommand(args[1:], stdout, stderr)
	case "version":
		fmt.Fprintf(stdout, "version=%s commit=%s date=%s\n", version, commit, date)
		return 0
	case "help":
		printCLIUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printCLIUsage(stderr)
		return 2
	}
}

func runRootFlags(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("knote", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		printCLIUsage(stderr)
	}
	showVersion := fs.Bool("version", false, "print version")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "version=%s commit=%s date=%s\n", version, commit, date)
		return 0
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unknown command %q\n\n", fs.Arg(0))
		printCLIUsage(stderr)
		return 2
	}
	printCLIUsage(stdout)
	return 0
}

func printCLIUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  knote serve [flags]              Run online Streamable HTTP / stdio MCP gateway (Linux/macOS)
  knote doc <cmd> [flags]          Manage remote documents (list, get, history, restore, put, patch, rm, mv)
  knote kb <cmd> [flags]           Manage remote knowledge bases (list, create)
  knote perm <cmd> [flags]         Manage remote ReBAC permissions (get, grant, revoke, restrict, unrestrict)
  knote token <cmd> [flags]        Manage personal/agent access tokens (create, list, revoke)
  knote mcp-config [flags]         Generate ready-to-paste MCP client config (generic, claude, cursor, fx, codex)
  knote sync [flags] <dir>         Synchronize a local Markdown directory to remote knote server
  knote pull [flags] <dir>         Incrementally pull remote Markdown documents to a local directory
  knote retrieve [flags]           Retrieve pre-authorized evidence from remote server (or --fake)
  knote status [flags]             Show remote server health and scope status
  knote revoke [flags]             Revoke resources, refresh scope, or reconcile OpenFGA tuples
  knote gc [flags]                 Sweep unreferenced orphan blobs from objectstore
  knote version                    Print version metadata
`)
}
