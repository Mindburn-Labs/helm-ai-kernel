package ruledraft

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
)

// Model is a model the person can have a draft from. The Kernel names none of
// its own: it finds what runs on this computer, and takes any address that
// speaks the chat completions format.
type Model struct {
	// Way is how it is asked: "server", or the name of an agent program that
	// is installed here and signed in by the person.
	Way  string `json:"way"`
	Name string `json:"name"`
	Base string `json:"base,omitzero"`
	// Models are the names a server offers.
	Models []string `json:"models,omitempty"`
	// Here is true when the sentence does not leave this computer.
	Here bool `json:"here"`
}

// Choice is what the person picked. Key is kept in memory only.
type Choice struct {
	Way   string `json:"way"`
	Base  string `json:"base"`
	Model string `json:"model"`
	Key   string `json:"key"`
}

const (
	WayServer = "server"
	wayClaude = "claude"
	wayCodex  = "codex"

	answerLimit  = 1 << 20
	draftTimeout = 3 * time.Minute // a local model may have to load first
)

// localServers are where the usual programs that serve a model listen.
var localServers = []struct{ name, base string }{
	{"Ollama", "http://127.0.0.1:11434/v1"}, {"LM Studio", "http://127.0.0.1:1234/v1"},
	{"llama.cpp", "http://127.0.0.1:8080/v1"}, {"vLLM", "http://127.0.0.1:8000/v1"},
}

// Find looks for models on this computer. It asks loopback addresses only.
func Find(ctx context.Context) []Model {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	servers := make([]Model, len(localServers))
	var wait sync.WaitGroup
	for i, server := range localServers {
		wait.Go(func() {
			if models, err := List(ctx, Choice{Base: server.base}); err == nil && len(models) > 0 {
				servers[i] = Model{Way: WayServer, Name: server.name, Base: server.base, Models: models, Here: true}
			}
		})
	}
	wait.Wait()
	found := slices.DeleteFunc(servers, func(m Model) bool { return m.Way == "" })
	for _, program := range []Model{{Way: wayClaude, Name: "Claude Code"}, {Way: wayCodex, Name: "Codex"}} {
		if _, err := exec.LookPath(program.Way); err == nil {
			found = append(found, program)
		}
	}
	return found
}

// client follows no redirect: a key goes to the address the person gave and
// nowhere else.
var client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func address(base string) (*url.URL, error) {
	if !strings.Contains(base, "://") {
		base = "https://" + base
	}
	parsed, err := url.Parse(strings.TrimRight(strings.TrimSpace(base), "/"))
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("this is not the address of a model server")
	}
	if parsed.Scheme != "https" && (parsed.Scheme != "http" || !isLocal(parsed)) {
		return nil, errors.New("a model server on another computer needs https")
	}
	if parsed.Path == "" {
		parsed.Path = "/v1"
	}
	return parsed, nil
}

func isLocal(server *url.URL) bool {
	return server.Hostname() == "localhost" || net.ParseIP(server.Hostname()).IsLoopback()
}

// errRefused is a server that did not take the request as it was written.
var errRefused = errors.New("the server did not take the request")

func request(ctx context.Context, choice Choice, method, path string, body any) ([]byte, error) {
	base, err := address(choice.Base)
	if err != nil {
		return nil, err
	}
	var content io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		content = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, base.JoinPath(path).String(), content)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if choice.Key != "" {
		req.Header.Set("Authorization", "Bearer "+choice.Key)
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, errors.New("the model did not answer in time")
		}
		return nil, fmt.Errorf("%s does not answer", base.Host)
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, answerLimit))
	if err != nil {
		return nil, fmt.Errorf("%s broke off its answer", base.Host)
	}
	if resp.StatusCode != http.StatusOK {
		var problem struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(answer, &problem)
		failure := fmt.Errorf("%s answered %s", base.Host, cmp.Or(clean(problem.Error.Message, 200), resp.Status))
		if resp.StatusCode == http.StatusBadRequest {
			failure = fmt.Errorf("%w: %w", errRefused, failure)
		}
		return nil, failure
	}
	return answer, nil
}

// List names the models of a server.
func List(ctx context.Context, choice Choice) ([]string, error) {
	answer, err := request(ctx, choice, http.MethodGet, "models", nil)
	if err != nil {
		return nil, err
	}
	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if json.Unmarshal(answer, &list) != nil {
		return nil, errors.New("the server gives no list of models")
	}
	var names []string
	for _, model := range list.Data[:min(len(list.Data), 500)] {
		if name := clean(model.ID, 200); name != "" {
			names = append(names, name)
		}
	}
	return names, nil
}

const task = `You turn one sentence of a person into a draft of a rule about what coding agents on their computer may call. The person checks the draft; you decide nothing.

Answer with one JSON object and nothing else:
{"kind": "never" | "ask" | "allow", "any": [MATCH, ...], "unsure": ["words of the sentence that no field stands for"]}

kind: never stops the call. ask stops it until the person says yes. allow lets it pass without a question; use it only when the sentence plainly permits something.
any: 1 to 24 kinds of call; a call that fits one of them falls under the rule.
MATCH has only these fields, each optional, and every one that is given must hold:
  "program": name of a command without its directory, such as "git"
  "args_all": arguments that must all be there, each one word as in the command, such as ["push", "main"]
  "args_any": arguments of which one must be there, such as ["--force", "-f"]
  "tool": name of a tool that is not a command, such as "WebFetch" or "mcp__github__*"
  "hosts": destinations, such as ["example.com", "*.example.com"]
  "paths": files, absolute, or beginning with ~/ or *, such as ["*/.env"]; "dir/*" is what stands in a folder, and "dir/." the folder as a whole, so the home folder is "~/."
  "workspaces": absolute directories of projects
No list holds more than 16 entries. Prefer few matches a person can read. * stands for any characters. args_all and args_any need program. A match needs a tool, a program, hosts or paths.
Cover the usual ways of doing what the sentence means, and nothing it does not mean. A volume, a bucket, a database or a project at a hosting service goes by the program of the service or a call to its address, never by rm. Customers, users, orders and other records are rows in a database or stand at a service such as Stripe: they go by the database's programs, such as psql, mysql, sqlite3 and mongosh, and by the program or the address of the service, never by rm. Add nothing that the sentence does not say to "unsure"; put there what you could not express.`

// FromModel asks the chosen model. The model gets the sentence and the names of
// the programs and tools the agents used, and nothing else.
func FromModel(ctx context.Context, choice Choice, text string, seen Seen) (Draft, error) {
	ctx, cancel := context.WithTimeout(ctx, draftTimeout)
	defer cancel()
	names, err := json.Marshal(map[string]any{
		"sentence":           text,
		"programs_used_here": named(slices.Sorted(maps.Keys(seen.Programs)), 200),
		"tools_used_here":    named(seen.Tools, 100),
	})
	if err != nil {
		return Draft{}, err
	}
	ask := map[string]func(context.Context, Choice, []message) (string, error){WayServer: askServer, wayClaude: askClaude, wayCodex: askCodex}[choice.Way]
	if ask == nil {
		return Draft{}, errors.New("choose a model first")
	}
	talk := []message{{"system", task}, {"user", string(names)}}
	for try := 0; ; try++ {
		answer, err := ask(ctx, choice, talk)
		if err != nil {
			return Draft{}, err
		}
		draft, err := read(answer)
		if err == nil {
			if note := gap(FromWords(text, seen), draft); note != "" {
				draft.Notes = append(draft.Notes, note)
			}
			return draft, nil
		}
		if try > 0 {
			return Draft{}, fmt.Errorf("the model gave no rule the Kernel can take: %w", err)
		}
		talk = append(talk, message{"assistant", clean(answer, 8000)}, message{"user", "The Kernel refuses this: " + err.Error() + ". Answer with the corrected JSON object only."})
	}
}

// gap says what a model's draft leaves open, by what HELM itself reads in the
// sentence. A small model answers with rm when it is asked to keep a customer,
// and the rule then looks finished.
func gap(own, draft Draft) string {
	files := !slices.ContainsFunc(draft.Any, func(m callrules.Match) bool { return !deletesFiles(m) })
	switch {
	case draft.Kind == callrules.Allow:
		return ""
	case own.lost != "" && files:
		return "It stops deleting files. “" + own.lost + "” in a database or at a service still get past it."
	case own.lost != "":
		return "The Kernel cannot tell whether these are all the ways to delete “" + own.lost + "”. Read what it stops."
	case own.Question != "":
		return own.Question
	case files && slices.ContainsFunc(own.Any, func(m callrules.Match) bool { return !deletesFiles(m) }):
		return "It stops deleting files only. The Kernel reads more in this sentence: choose “The Kernel, no AI”."
	}
	return ""
}

// deletesFiles reports a match that is about files on this computer alone.
func deletesFiles(m callrules.Match) bool {
	if m.Program == "git" {
		return slices.Contains(m.ArgsAll, "clean")
	}
	return fileDeleters[m.Program] || m.Program == "" && m.Tool == "" && len(m.Hosts) == 0
}

var fileDeleters = words(`rm rmdir unlink shred trash srm del find fd`)

// named keeps what is a name and no text. An agent chose these names, and they
// are not to talk to the model.
func named(names []string, limit int) []string {
	names = slices.DeleteFunc(slices.Clone(names), func(name string) bool { return !namePattern.MatchString(name) })
	return names[:min(len(names), limit)]
}

var namePattern = regexp.MustCompile(`^[A-Za-z0-9_.+-]{1,64}$`)

// read takes the first JSON object of an answer, as strictly as the Kernel
// takes a rule.
func read(answer string) (Draft, error) {
	start := strings.IndexByte(answer, '{')
	if start < 0 {
		return Draft{}, errors.New("there is no JSON object in the answer")
	}
	var found struct {
		Kind   string            `json:"kind"`
		Any    []callrules.Match `json:"any"`
		Unsure []string          `json:"unsure"`
	}
	decoder := json.NewDecoder(strings.NewReader(answer[start:]))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&found); err != nil {
		return Draft{}, fmt.Errorf("the JSON does not have the asked form: %w", err)
	}
	if err := (callrules.Rule{ID: "rule_0000000000000000", Kind: found.Kind, Any: found.Any}).Validate(); err != nil {
		return Draft{}, err
	}
	draft := Draft{Kind: found.Kind, KindGiven: true, Any: found.Any, Unsure: []string{}, Notes: []string{}}
	for _, words := range found.Unsure[:min(len(found.Unsure), 12)] {
		if words = clean(words, 120); words != "" {
			draft.Unsure = append(draft.Unsure, words)
		}
	}
	return draft, nil
}

// clean makes text of a model or a server fit to show.
func clean(text string, limit int) string {
	text = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r == '\u202e' || r == '\u200b' || r < ' ' {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(text, ""))), " ")
	if runes := []rune(text); len(runes) > limit {
		return string(runes[:limit]) + "…"
	}
	return text
}

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

func askServer(ctx context.Context, choice Choice, talk []message) (string, error) {
	if choice.Model == "" {
		return "", errors.New("choose one of the server's models")
	}
	body := map[string]any{"model": choice.Model, "messages": talk, "stream": false}
	base, err := address(choice.Base)
	if err != nil {
		return "", err
	}
	if isLocal(base) {
		// A model on this computer that thinks first takes minutes for a draft
		// that the Kernel checks anyway.
		body["reasoning_effort"] = "none"
	}
	answer, err := request(ctx, choice, http.MethodPost, "chat/completions", body)
	if isLocal(base) && errors.Is(err, errRefused) {
		delete(body, "reasoning_effort")
		answer, err = request(ctx, choice, http.MethodPost, "chat/completions", body)
	}
	if err != nil {
		return "", err
	}
	var reply struct {
		Choices []struct {
			Message message `json:"message"`
		} `json:"choices"`
	}
	if json.Unmarshal(answer, &reply) != nil || len(reply.Choices) == 0 {
		return "", errors.New("the server's answer is not a chat completion")
	}
	_, content, thought := strings.Cut(reply.Choices[0].Message.Content, "</think>")
	if !thought {
		content = reply.Choices[0].Message.Content
	}
	return content, nil
}

func script(talk []message) string {
	var text strings.Builder
	for _, m := range talk {
		fmt.Fprintf(&text, "%s:\n%s\n\n", m.Role, m.Content)
	}
	return text.String()
}

// askClaude starts the person's own Claude Code without tools, settings, hooks
// or servers of their own.
func askClaude(ctx context.Context, choice Choice, talk []message) (string, error) {
	args := []string{"-p", "--tools", "", "--setting-sources", "", "--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence", "--output-format", "text", "--system-prompt", talk[0].Content}
	if choice.Model != "" {
		args = append(args, "--model", choice.Model)
	}
	return runAgent(ctx, "claude", args, script(talk[1:]), "")
}

// askCodex starts the person's own Codex the same way: it can read a prompt and
// write an answer.
func askCodex(ctx context.Context, choice Choice, talk []message) (string, error) {
	dir, err := os.MkdirTemp("", "helm-draft-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	last := filepath.Join(dir, "answer")
	args := []string{"exec", "--skip-git-repo-check", "--ephemeral", "--ignore-user-config", "-s", "read-only", "-C", dir, "-o", last, "-c", `model_reasoning_effort="low"`, "-c", `web_search="disabled"`}
	for _, feature := range []string{"shell_tool", "unified_exec", "apps", "plugins", "hooks", "browser_use", "computer_use", "memories"} {
		args = append(args, "-c", "features."+feature+"=false")
	}
	if choice.Model != "" {
		args = append(args, "-m", choice.Model)
	}
	return runAgent(ctx, "codex", append(args, "-"), script(talk), last)
}

func runAgent(ctx context.Context, name string, args []string, input, answerFile string) (string, error) {
	program, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("%s is not installed", name)
	}
	cmd := exec.CommandContext(ctx, program, args...) //nolint:gosec // G204: the person's own claude or codex, started without a shell.
	cmd.Dir, cmd.WaitDelay = os.TempDir(), 5*time.Second
	cmd.Stdin = strings.NewReader(input)
	// An agent that starts the console must not make this one think it is its child.
	cmd.Env = slices.DeleteFunc(os.Environ(), func(entry string) bool {
		return strings.HasPrefix(entry, "CLAUDECODE=") || strings.HasPrefix(entry, "CLAUDE_CODE_")
	})
	var problem bytes.Buffer
	cmd.Stderr = &problem
	output, err := cmd.Output()
	switch {
	case ctx.Err() != nil:
		return "", errors.New("the model did not answer in time")
	case err != nil:
		return "", fmt.Errorf("%s did not answer: %s", name, cmp.Or(clean(problem.String(), 200), clean(string(output), 200), err.Error()))
	case answerFile == "":
		return string(output[:min(len(output), answerLimit)]), nil
	}
	answer, err := os.ReadFile(answerFile) //nolint:gosec // G304: a file in the temporary folder that askCodex made.
	if err != nil {
		return "", fmt.Errorf("%s gave no answer", name)
	}
	return string(answer[:min(len(answer), answerLimit)]), nil
}
