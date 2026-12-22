package main

// quantum_posture: the storage witness uses an operator-held classical Ed25519 seed.

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/evidence"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/verifier/packfs"
)

func runWitnessStorage(args []string, out, stderr io.Writer) int {
	cmd := flag.NewFlagSet("evidence witness-storage", flag.ContinueOnError)
	cmd.SetOutput(stderr)
	var source evidence.StorageWitnessSource
	var key, version, keyFile string
	cmd.IntVar(&source.MinRetentionDays, "min-retention-days", 1, "Minimum remaining COMPLIANCE retention to witness, in days")
	cmd.StringVar(&source.Endpoint, "endpoint", "", "Operator-pinned S3 HTTPS origin")
	cmd.StringVar(&source.Region, "region", "us-east-1", "S3 region")
	cmd.StringVar(&source.Bucket, "bucket", "", "Operator-pinned bucket")
	cmd.StringVar(&source.Prefix, "prefix", "", "Operator-pinned key prefix")
	cmd.StringVar(&key, "key", "", "Stored object key")
	cmd.StringVar(&version, "version-id", "", "Exact version returned by the upload")
	cmd.StringVar(&keyFile, "signing-key-file", "", "Protected file containing a hex Ed25519 seed")
	if err := cmd.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if cmd.NArg() != 0 || keyFile == "" || key == "" || version == "" {
		fmt.Fprintln(stderr, "Expected --signing-key-file, --key and --version-id")
		return 2
	}
	seedHex, err := packfs.ReadPathLimit(keyFile, 256)
	if err != nil {
		fmt.Fprintf(stderr, "Read storage witness key: %v\n", err)
		return 2
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(seedHex)))
	if err != nil || len(seed) != ed25519.SeedSize {
		fmt.Fprintln(stderr, "Storage witness key must contain a 32-byte hex Ed25519 seed")
		return 2
	}
	envelope, err := evidence.WitnessS3ObjectLock(context.Background(), source, key, version, ed25519.NewKeyFromSeed(seed))
	if err != nil {
		fmt.Fprintf(stderr, "Witness storage: %v\n", err)
		return 1
	}
	if err := json.NewEncoder(out).Encode(envelope); err != nil {
		fmt.Fprintf(stderr, "Write storage witness: %v\n", err)
		return 1
	}
	return 0
}
