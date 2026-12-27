package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kms"
)

//nolint:gosec // G101: a help text; it holds no credential.
const credentialKeysUsage = `Usage: helm-ai-kernel credential-keys <init|status|rotate|revoke VERSION> [--data-dir DIR]

Manages the keystore that seals stored provider credentials
(<data-dir>/keys/credentials.keystore.json). The server loads it at start, so
a change takes effect on the server's next start.

  init            create the keystore; refuses one that exists. A server that
                  only loads it, such as helm-model-gateway, needs this first
  status          show the active version and the usable and revoked versions
  rotate          add a new key and make it active; older versions still decrypt
  revoke VERSION  delete a retired version for good

Rows are re-sealed under the active key when the server reads them. Revoke a
version only after rotating, restarting and letting the credentials be read:
a row still sealed under a revoked version no longer opens.
`

func init() {
	Register(Subcommand{
		Name:   "credential-keys",
		Usage:  "Rotate or revoke the keys that seal stored provider credentials",
		RunFn:  runCredentialKeysCmd,
		HelpFn: func(stdout io.Writer) { fmt.Fprint(stdout, credentialKeysUsage) },
	})
}

func runCredentialKeysCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, credentialKeysUsage)
		return 2
	}
	if args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(stdout, credentialKeysUsage)
		return 0
	}
	action := args[0]
	fs := flag.NewFlagSet("credential-keys "+action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", "", "runtime data directory (default: $HELM_DATA_DIR, then ./data)")
	// Flags may come before or after the VERSION argument.
	var positional []string
	for rest := args[1:]; ; {
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		positional = append(positional, fs.Arg(0))
		rest = fs.Args()[1:]
	}

	wantArgs := 0
	if action == "revoke" {
		wantArgs = 1
	}
	if action != "init" && action != "status" && action != "rotate" && action != "revoke" || len(positional) != wantArgs {
		fmt.Fprint(stderr, credentialKeysUsage)
		return 2
	}

	path := kmsKeystorePath(*dataDir)
	// Only init creates a keystore: a new one anywhere else would hide a wrong
	// --data-dir.
	open := kms.LoadLocalKMS
	if action == "init" {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(stderr, "credential-keys: init: %s exists or cannot be checked; it is left as it is\n", path)
			return 1
		}
		open = kms.NewLocalKMS
	}
	k, err := open(path)
	if err != nil {
		fmt.Fprintf(stderr, "credential-keys: %v\n", err)
		return 1
	}

	switch action {
	case "rotate":
		version, err := k.Rotate()
		if err != nil {
			fmt.Fprintf(stderr, "credential-keys: rotate: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "rotated: v%d is active; restart the server to use it\n", version)
	case "revoke":
		version, err := strconv.Atoi(positional[0])
		if err != nil {
			fmt.Fprintf(stderr, "credential-keys: revoke: version must be a number, got %q\n", positional[0])
			return 2
		}
		if err := k.Revoke(version); err != nil {
			fmt.Fprintf(stderr, "credential-keys: revoke: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "revoked: v%d\n", version)
	}

	active, usable, revoked := k.KeyVersions()
	fmt.Fprintf(stdout, "keystore: %s\nactive: v%d\nusable: %s\nrevoked: %s\n", path, active, versionList(usable), versionList(revoked))
	return 0
}

func versionList(versions []int) string {
	if len(versions) == 0 {
		return "none"
	}
	parts := make([]string, len(versions))
	for i, v := range versions {
		parts[i] = "v" + strconv.Itoa(v)
	}
	return strings.Join(parts, " ")
}
