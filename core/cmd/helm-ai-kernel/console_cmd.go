// quantum_posture: the console checks receipts with the classical Ed25519
// workstation key; no post-quantum or hybrid primitives are used in this file.

package main

import (
	"bufio"
	"cmp"
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"github.com/mattn/go-isatty"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/localconsole"
)

const consoleCommandUsage = "Open the Kernel console: a local page that shows what your agents asked for and what the Kernel answered"

// consolePort is the port the console asks for. It takes any free one when
// this one is in use.
const consolePort = 7717

func init() {
	Register(Subcommand{
		Name:   "console",
		Usage:  consoleCommandUsage,
		RunFn:  runConsoleCmd,
		HelpFn: printConsoleUsage,
	})
}

type consoleOptions struct {
	dataDir         string
	policyProfile   string
	signingSeedFile string
	port            int
	noOpen          bool
}

func consoleFlags(opts *consoleOptions, output io.Writer) *flag.FlagSet {
	flags := flag.NewFlagSet("console", flag.ContinueOnError)
	flags.SetOutput(output)
	flags.StringVar(&opts.dataDir, "data-dir", "", "Directory for Kernel local state (default: the one that the installed hook names, else "+defaultSetupDataDir()+")")
	flags.StringVar(&opts.policyProfile, "policy-profile", "", "Policy profile that rules are tried with (default: the one that the installed hook names)")
	flags.StringVar(&opts.signingSeedFile, "signing-seed-file", "", "Key that signs the records and your rules (default: the one that the installed hook names, else the one in --data-dir)")
	flags.IntVar(&opts.port, "port", consolePort, "Port on 127.0.0.1; any free one when it is in use")
	flags.BoolVar(&opts.noOpen, "no-open", false, "Print the link and open no browser")
	return flags
}

func printConsoleUsage(stdout io.Writer) {
	fmt.Fprintln(stdout, "Usage: helm-ai-kernel console [flags]")
	fmt.Fprintln(stdout, "\n"+consoleCommandUsage+".")
	fmt.Fprintln(stdout, `
There you also write a rule in your own words, see which of the recorded calls
it would have stopped, turn it on, and answer the calls that wait for you.

It runs until you stop it with Ctrl+C and listens on 127.0.0.1 only. Nothing
leaves this computer, with one exception: when you choose a model to read your
sentence, that model gets the sentence and the names of the programs and tools
your agents have used.

Flags:`)
	consoleFlags(new(consoleOptions), stdout).PrintDefaults()
}

func runConsoleCmd(args []string, stdout, stderr io.Writer) int {
	var opts consoleOptions
	flags := consoleFlags(&opts, stderr)
	flags.Usage = func() { printConsoleUsage(stderr) }
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(stderr, "Error: unexpected argument: %s\n", flags.Arg(0))
		return 2
	}
	if opts.port < 0 || opts.port > 65535 {
		fmt.Fprintln(stderr, "Error: --port must be between 0 and 65535")
		return 2
	}
	if err := opts.settle(); err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var input io.Reader
	if isatty.IsTerminal(os.Stdin.Fd()) {
		input = os.Stdin
	}
	if err := serveConsole(ctx, opts, input, stdout); err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}
	return 0
}

// settle fills in what the person did not name from the installed hook.
func (o *consoleOptions) settle() (err error) {
	if o.dataDir != "" {
		if o.dataDir, err = normalizedWorkstationDataDir(o.dataDir); err != nil {
			return err
		}
	}
	hook := installedHookPlace(o.dataDir)
	o.policyProfile = cmp.Or(o.policyProfile, hook.policyProfile)
	o.signingSeedFile = cmp.Or(o.signingSeedFile, hook.signingSeedFile)
	o.dataDir, err = normalizedWorkstationDataDir(cmp.Or(o.dataDir, hook.dataDir, defaultSetupDataDir()))
	return err
}

// signer is the public key that signs the records of this computer. It makes no
// key: ok is false when none signs yet.
func (o *consoleOptions) signer() (key ed25519.PublicKey, ok bool, err error) {
	if o.signingSeedFile != "" {
		seed, err := loadSigningSeed("", o.signingSeedFile)
		if err != nil {
			return nil, false, err
		}
		return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey), true, nil
	}
	key, _, ok, err = resolveTrustedWorkstationPublicKey(o.dataDir, "")
	return key, ok, err
}

// serveConsole runs the console until ctx ends. Each line on input, when there
// is one, asks for a new link.
func serveConsole(ctx context.Context, opts consoleOptions, input io.Reader, stdout io.Writer) error {
	server, err := localconsole.Listen(opts.server(), opts.port)
	if err != nil {
		return err
	}
	link := server.Link()
	fmt.Fprintf(stdout, "Kernel console   %s\n", link)
	fmt.Fprintln(stdout, "The link opens it once, on this computer only.")
	if input != nil {
		fmt.Fprintln(stdout, "Enter: a new link   Ctrl+C: stop")
		go func() {
			lines := bufio.NewScanner(input)
			for lines.Scan() {
				fmt.Fprintf(stdout, "Kernel console   %s\n", server.Link())
			}
		}()
	}
	if !opts.noOpen {
		// The browser spends the code of the printed link, so that what stays in
		// the terminal opens nothing.
		page, err := openConsolePage(link)
		if err != nil {
			fmt.Fprintln(stdout, "No browser could be opened here. Open the link yourself.")
		}
		if page != "" {
			defer os.RemoveAll(filepath.Dir(page))
		}
	}
	return server.Serve(ctx)
}

// server is what the console shows and decides with.
func (o consoleOptions) server() localconsole.Options {
	return localconsole.Options{
		Locate: func() (string, ed25519.PublicKey, bool, error) {
			key, ok, err := o.signer()
			if err != nil || !ok {
				return "", nil, false, err
			}
			return hookCallJournalPath(o.dataDir, key), key, true, nil
		},
		Routed: func(client, tool string) bool {
			return setupMatcherRoutes(client, setupHookMatcher(client), tool)
		},
		Clients: consoleClients,
		Claude:  cmp.Or(os.Getenv("CLAUDE_CONFIG_DIR"), setupUserPath(".claude")),
		Codex:   cmp.Or(os.Getenv("CODEX_HOME"), setupUserPath(".codex")),
		Rules:   newConsoleRules(o),
		Version: displayVersion(),
	}
}

// openConsolePage opens link in the person's browser. The link stands in a
// file that only this user can read, not among the arguments of a process,
// which every user of the computer can list.
func openConsolePage(link string) (string, error) {
	name := "xdg-open"
	switch runtime.GOOS {
	case "darwin":
		name = "open"
	case "windows":
		name = "explorer"
	}
	opener, err := exec.LookPath(name)
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp("", "helm-console-") // 0700
	if err != nil {
		return "", err
	}
	page := filepath.Join(dir, "open.html")
	content := `<!doctype html><meta charset="utf-8"><title>Kernel console</title><meta name="referrer" content="no-referrer">` +
		`<meta http-equiv="refresh" content="0;url=` + link + `"><a href="` + link + `">Open the Kernel console</a>` + "\n"
	if err := os.WriteFile(page, []byte(content), 0o600); err != nil {
		return page, err
	}
	command := exec.Command(opener, page) //nolint:gosec // G204: the platform's own opener and a file made above.
	if err := command.Start(); err != nil {
		return page, err
	}
	go func() { _ = command.Wait() }()
	return page, nil
}

// hookPlace is what an installed hook names: where it keeps its state, the
// policy it decides with and the key it signs with.
type hookPlace struct {
	dataDir, policyProfile, signingSeedFile string
}

// installedHookPlace is the place of the hook in the user's own configuration,
// or in that of the project the command was started in: of the one that keeps
// its state in dataDir, or of the first one when dataDir is empty. All of it comes from one hook, because rules that are signed with
// the key of another one would make the hook refuse every call.
func installedHookPlace(dataDir string) hookPlace {
	for _, installed := range consoleInstalls() {
		client, opts := installed.client, installed.opts
		commands, _ := setupHookCommands(opts, setupHookConfigPath(opts)) // The page says when it cannot be read.
		for _, command := range commands {
			if !strings.HasPrefix(hookCommandArguments(bareHookCommand(command)), "hook pre-tool --client "+client.id+" ") {
				continue
			}
			words, err := staticSetupHookWords(command)
			if err != nil {
				continue
			}
			named := func(flag string) string {
				if i := slices.Index(words, flag); i >= 0 && i+1 < len(words) {
					return words[i+1]
				}
				return ""
			}
			place := hookPlace{named("--data-dir"), named("--policy-profile"), named("--signing-seed-file")}
			if filepath.IsAbs(place.dataDir) && (dataDir == "" || filepath.Clean(place.dataDir) == dataDir) {
				return place
			}
		}
	}
	return hookPlace{}
}

type consoleClient struct{ id, name string }

// consoleClientNames are the clients setup installs the hook in by itself.
var consoleClientNames = []consoleClient{{"claude-code", "Claude Code"}, {"codex", "Codex"}}

type consoleInstall struct {
	client consoleClient
	opts   setupOptions
}

// consoleInstalls are the places where setup can have put the hook of a client:
// for every project of this user first, then for the project the command was
// started in.
func consoleInstalls() []consoleInstall {
	var places []consoleInstall
	for _, scope := range []string{"user", "project"} {
		for _, client := range consoleClientNames {
			if opts, code := parseSetupFleetArgs("console", nil, io.Discard); code == 0 {
				opts.Target, opts.Scope = client.id, scope
				places = append(places, consoleInstall{client, opts})
			}
		}
	}
	return places
}

// consoleClientName is the name a person knows a client by.
func consoleClientName(id string) string {
	for _, client := range consoleClientNames {
		if client.id == id {
			return client.name
		}
	}
	switch id {
	case "hermes":
		return "Hermes"
	case "deepseek":
		return "DeepSeek Harness"
	}
	return id
}

// consoleClients says which clients are on this computer and whether each asks
// the hook, in every project or only in the one the command was started in. A
// hook that another project installed is seen by its records.
func consoleClients() []localconsole.Client {
	clients := make([]localconsole.Client, 0, len(consoleClientNames))
	for _, known := range consoleClientNames {
		client := localconsole.Client{ID: known.id, Name: known.name}
		_, missing := setupFindClient(known.id)
		client.Found = missing == nil
		for _, place := range consoleInstalls() {
			if place.client != known || client.Hooked {
				continue
			}
			place.opts.noProbe = true // The page asks again and again.
			summary, err := inspectSetupTarget(place.opts, known.id)
			if err != nil || !summary.HookInstalled {
				continue
			}
			client.Hooked = true
			if place.opts.Scope == "project" {
				client.Project = filepath.Base(place.opts.Workspace)
			}
			switch {
			case summary.HookFailsOpen:
				client.Repair = "fails_open"
			case summary.HookMatcherOutdated:
				client.Repair = "outdated"
			case summary.HookCannotWait:
				client.Repair = "cannot_wait"
			case summary.CodexTrustPending:
				client.Repair = "trust_pending"
			}
		}
		clients = append(clients, client)
	}
	return clients
}
