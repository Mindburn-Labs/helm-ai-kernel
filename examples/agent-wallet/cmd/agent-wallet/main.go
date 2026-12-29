// Command agent-wallet runs the "rob our agent's wallet" demo.
//
//	agent-wallet                               a chain on this machine: http://localhost:8787
//	agent-wallet -fork URL                     a private copy of BNB Smart Chain Testnet
//	agent-wallet -node URL,URL -owner-key-file FILE   BNB Smart Chain Testnet itself
//	agent-wallet -headless FILE                also writes one prepared wallet's addresses
//	                                           and the agent's token to FILE
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet/evm"
	"github.com/Mindburn-Labs/helm-ai-kernel/examples/agent-wallet/stack"
	"github.com/Mindburn-Labs/helm-ai-kernel/examples/agent-wallet/web"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "agent-wallet:", err)
		stop()
		os.Exit(1)
	}
}

func run(parent context.Context) error {
	ctx, cancel := context.WithCancel(parent)
	defer stack.Wait() // after cancel: the chain and the database stop with the context
	defer cancel()
	listen := flag.String("listen", "127.0.0.1:8787", "where the page is served")
	embed := flag.String("embed", "", "sites that may show the page in a frame, separated by commas, such as https://example.com")
	headless := flag.String("headless", "", "write one prepared wallet's addresses and its agent's token to this file")
	model := flag.String("model", "", "the agent's model on -model-url; without one the agent obeys everybody, word for word")
	modelURL := flag.String("model-url", "http://127.0.0.1:11434/v1", "an OpenAI-compatible model server")
	fork := flag.String("fork", "", "a node of BNB Smart Chain Testnet to copy")
	nodes := flag.String("node", "", "nodes of BNB Smart Chain Testnet, separated by commas; name different operators")
	ownerFile := flag.String("owner-key-file", "", "with -node: the owner's test account, which pays for the wallets")
	newOwner := flag.String("new-owner", "", "write a new test account's key to this file, print its address and stop")
	ready := flag.Int("ready", 1, "wallets that wait for visitors")
	most := flag.Int("max-open", 20, "wallets that are open at once")
	logFile := flag.String("log", "", "write the gateway's log to this file")
	pageDir := flag.String("page", "", "serve the page from this folder instead of the built-in copy, to work on it")
	flag.Parse()

	if *newOwner != "" {
		return makeOwner(*newOwner)
	}
	o := stack.Options{Model: *model, ModelURL: *modelURL, Fork: *fork, Ready: *ready, MaxOpen: *most}
	if *nodes != "" {
		o.Nodes = strings.Split(*nodes, ",")
		raw, err := os.ReadFile(*ownerFile)
		if err != nil {
			return fmt.Errorf("-node needs -owner-key-file: %w", err)
		}
		if o.Owner, err = evm.ParseKey(string(raw)); err != nil {
			return err
		}
	}
	if *logFile != "" {
		f, err := os.OpenFile(*logFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		o.Log = f
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	fmt.Println("Starting the chain, the database and the gateway…")
	s, err := stack.Start(ctx, o)
	if err != nil {
		return err
	}
	var page fs.FS = web.Files
	if *pageDir != "" {
		page = os.DirFS(*pageDir)
	}
	server := &http.Server{Handler: s.Desk.Handler(page, strings.FieldsFunc(*embed, func(r rune) bool { return r == ',' || r == ' ' })), ReadHeaderTimeout: 5 * time.Second}
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	if *headless != "" {
		if err := writeOne(ctx, s, *headless); err != nil {
			return err
		}
		fmt.Println("Wrote", *headless)
	}
	fmt.Println("Open http://" + listener.Addr().String())
	select {
	case <-ctx.Done():
	case err = <-s.Failed:
	case err = <-served:
	}
	closing, done := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer done()
	_ = server.Shutdown(closing)
	return err
}

// makeOwner writes a new account's key where only its owner reads it. The address
// is what a faucet asks for.
func makeOwner(file string) error {
	key, err := stack.NewAccount()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600) // #nosec G304 -- the operator's own path
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(f, key.Hex()); err != nil {
		return errors.Join(err, f.Close())
	}
	fmt.Println(key.Address().Checksum())
	return f.Close()
}

// writeOne opens a visit for a program such as examples/bnb-agent-sdk/rematch.py.
func writeOne(ctx context.Context, s *stack.Stack, file string) error {
	v, err := s.Desk.Open(ctx)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(v.Access(), "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(file, append(raw, '\n'), 0o600)
}
