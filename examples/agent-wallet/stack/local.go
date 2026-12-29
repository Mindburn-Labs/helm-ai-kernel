package stack

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "github.com/lib/pq" // the Postgres driver of startPostgres

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet/evm"
)

const (
	localChain = 31337
	// foundryHome is where the README unpacks the pinned Foundry release.
	foundryHome = ".cache/helm-agent-wallet/foundry-v1.11.0"
	// postgresImage is Postgres 16, by digest.
	postgresImage = "postgres@sha256:17e67d7b9890c99b055ba1e0d5c5be4ec27c9d3a72bda32db24a5e5d8a85af0c"
)

var stopping sync.WaitGroup

// Wait returns when the chain and the database that Start ran have stopped. Call
// it after the context ended and before the process does.
func Wait() { stopping.Wait() }

// Anvil finds the local chain's program.
func Anvil() (string, error) {
	if home, err := os.UserHomeDir(); err == nil {
		if path := filepath.Join(home, foundryHome, "anvil"); exec.Command(path, "--version").Run() == nil { // #nosec G204 -- a fixed path
			return path, nil
		}
	}
	path, err := exec.LookPath("anvil")
	if err != nil {
		return "", errors.New("anvil is not installed: see examples/agent-wallet/README.md")
	}
	return path, nil
}

// startChain runs a chain until ctx ends: an empty one, or a private copy of the
// network at fork. It makes a
// block a second and a block is final two later. Not faster: anvil gives every
// block a second of its own, so its clock would run ahead, and the gateway believes
// no block from the future.
func startChain(ctx context.Context, id uint64, fork string) (string, error) {
	bin, err := Anvil()
	if err != nil {
		return "", err
	}
	port, err := freePort()
	if err != nil {
		return "", err
	}
	args := []string{"--host", "127.0.0.1", "--port", port, "--chain-id", fmt.Sprint(id), "--hardfork", "osaka", "--block-time", "1", "--slots-in-an-epoch", "1", "--silent"}
	if fork != "" {
		// Public nodes answer slowly and refuse bursts: ask gently and try again.
		args = append(args, "--fork-url", fork, "--retries", "10", "--fork-retry-backoff", "500", "--compute-units-per-second", "100")
	}
	cmd := exec.CommandContext(ctx, bin, args...) // #nosec G204 -- the anvil this package found
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return "", err
	}
	exited := make(chan error, 1)
	stopping.Go(func() { exited <- cmd.Wait() })
	url := "http://127.0.0.1:" + port
	node, err := evm.NewNode(url)
	if err != nil {
		return "", err
	}
	for range 300 {
		var got evm.Quantity
		if err := node.Read(ctx, &got, "eth_chainId"); err == nil && uint64(got) == id {
			return url, nil
		}
		select {
		case err := <-exited:
			return "", fmt.Errorf("anvil stopped: %w", err)
		case <-time.After(100 * time.Millisecond):
		}
	}
	return "", errors.New("anvil did not answer in thirty seconds")
}

// startPostgres runs a database until ctx ends and returns its address. The
// gateway gets a role that is not a superuser, so its tenant row policies hold.
func startPostgres(ctx context.Context) (string, error) {
	port, err := freePort()
	if err != nil {
		return "", err
	}
	name := "helm-agent-wallet-" + port
	// Without the context: a docker client killed half-way leaves the container.
	run := exec.Command("docker", "run", "--rm", "-d", "--name", name, "-p", "127.0.0.1:"+port+":5432", // #nosec G204 -- fixed arguments
		"-e", "POSTGRES_PASSWORD=local", postgresImage)
	out, err := run.CombinedOutput()
	stopping.Go(func() {
		<-ctx.Done()
		_ = exec.Command("docker", "rm", "-f", "-v", name).Run() // #nosec G204 -- the container started above, with its data
	})
	if err != nil {
		return "", fmt.Errorf("docker run: %w: %s", err, strings.TrimSpace(string(out)))
	}
	at := "@127.0.0.1:" + port
	db, err := sql.Open("postgres", "postgres://postgres:local"+at+"/postgres?sslmode=disable")
	if err != nil {
		return "", err
	}
	defer func() { _ = db.Close() }()
	for range 600 {
		if err = db.PingContext(ctx); err == nil {
			for _, q := range []string{"CREATE ROLE helm LOGIN PASSWORD 'local'", "CREATE DATABASE helm OWNER helm"} {
				if _, err := db.ExecContext(ctx, q); err != nil {
					return "", err
				}
			}
			return "postgres://helm:local" + at + "/helm?sslmode=disable", nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return "", fmt.Errorf("the database did not start: %w", err)
}

func freePort() (string, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer func() { _ = l.Close() }()
	_, port, err := net.SplitHostPort(l.Addr().String())
	return port, err
}
