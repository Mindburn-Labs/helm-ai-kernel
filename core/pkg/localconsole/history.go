package localconsole

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/canonicalize"
)

// A call record holds the SHA-256 of a call's input, not the input. What the
// agent asked for in words stands in the client's own history on this computer.
// The console reads it there and compares the two, so the command on the page
// is shown as proven only when its digest is the recorded one. Nothing read
// here is stored or sent.

// pastCall is one call as the client's history tells it.
type pastCall struct {
	id     string
	tool   string
	sha    string // of the canonical input, as the hook computes it
	at     time.Time
	asked  string // what the person had last written
	verb   string
	object string
	whole  bool // object is all of it
	used   bool // a record was joined to it
	helper bool // made by a helper agent of the session
	logged time.Time
	told   refusal // what the hook told the agent when it stopped the call

	// Where the input stands. It can be large, so it is read again for the one
	// call that is opened.
	client string
	path   string
	offset int64

	held map[string]any // the input of a call that waits, which has no history yet
}

// sessionLog follows the history files of one session.
type sessionLog struct {
	files map[string]*logFile
	calls []*pastCall
	byID  map[string]*pastCall
	bySHA map[string][]*pastCall
	told  []*pastCall // calls the hook stopped, in the order the history tells it
}

// refusal is the hook's answer as the client kept it. It counts for a record
// only when it names a decision of that record.
type refusal struct{ decision, reason string }

type logFile struct {
	path   string
	client string
	offset int64 // of the next line
	line   int64 // of the line being read
	asked  string
	helper bool
}

type history struct {
	claude, codex string // the clients' own directories
	sessions      map[string]*sessionLog
	folders       map[string]*folder
	listed        time.Time
	now           func() time.Time
}

// folder is one directory of histories as it was last listed. It is listed
// again only when it has changed: a client keeps thousands of files.
type folder struct {
	client  string
	changed time.Time
	files   map[string]string // by session
}

// folderSweep is how often the directories are looked at for a new file.
const folderSweep = 500 * time.Millisecond

var sessionIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{7,127}$`)

// historyLineLimit bounds one line of a history: a longer one is skipped. The
// hook reads at most 4 MiB of input.
const historyLineLimit = 8 << 20

func newHistory(claude, codex string, now func() time.Time) *history {
	return &history{claude: claude, codex: codex, sessions: map[string]*sessionLog{}, folders: map[string]*folder{}, now: now}
}

// read takes in what the session's files hold beyond what was read before.
func (h *history) read(client, session string) *sessionLog {
	key := client + "\x00" + session
	log := h.sessions[key]
	if log == nil {
		log = &sessionLog{files: map[string]*logFile{}, byID: map[string]*pastCall{}, bySHA: map[string][]*pastCall{}}
		h.sessions[key] = log
	}
	if !sessionIDPattern.MatchString(session) {
		return log
	}
	for _, path := range h.find(client, session) {
		file := log.files[path]
		if file == nil {
			file = &logFile{path: path, client: client, helper: strings.Contains(path, string(filepath.Separator)+"subagents"+string(filepath.Separator))}
			log.files[path] = file
		}
		h.follow(file, log)
	}
	return log
}

// find names the files of a session: its own, and those of its helpers.
func (h *history) find(client, session string) []string {
	h.list()
	var paths []string
	for path, folder := range h.folders {
		file := folder.files[session]
		if folder.client != client || file == "" {
			continue
		}
		paths = append(paths, file)
		if client != "claude-code" {
			continue
		}
		helpers := filepath.Join(path, session, "subagents")
		entries, _ := os.ReadDir(helpers)
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), ".jsonl") {
				paths = append(paths, filepath.Join(helpers, entry.Name()))
			}
		}
	}
	return paths
}

// list looks for directories and files that are new since the last time.
func (h *history) list() {
	now := h.now()
	if now.Sub(h.listed) < folderSweep {
		return
	}
	h.listed = now
	for client, pattern := range map[string]string{"claude-code": filepath.Join(h.claude, "projects", "*"), "codex": filepath.Join(h.codex, "sessions", "*", "*", "*")} {
		if client == "claude-code" && h.claude == "" || client == "codex" && h.codex == "" {
			continue
		}
		paths, _ := filepath.Glob(pattern)
		for _, path := range paths {
			info, err := os.Stat(path)
			if err != nil || !info.IsDir() {
				continue
			}
			known := h.folders[path]
			if known != nil && known.changed.Equal(info.ModTime()) {
				continue
			}
			entries, err := os.ReadDir(path)
			if err != nil {
				continue
			}
			found := &folder{client: client, changed: info.ModTime(), files: map[string]string{}}
			for _, entry := range entries {
				if session := sessionOfFile(client, entry.Name()); session != "" {
					found.files[session] = filepath.Join(path, entry.Name())
				}
			}
			h.folders[path] = found
		}
	}
}

// sessionOfFile is the session a history is named after.
func sessionOfFile(client, name string) string {
	name, isHistory := strings.CutSuffix(name, ".jsonl")
	if !isHistory {
		return ""
	}
	if client == "codex" { // rollout-<time>-<session>
		if !strings.HasPrefix(name, "rollout-") || len(name) <= 36 {
			return ""
		}
		return name[len(name)-36:]
	}
	return name
}

func (h *history) follow(state *logFile, log *sessionLog) {
	file, err := os.Open(state.path)
	if err != nil {
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.Size() <= state.offset {
		return
	}
	if _, err := file.Seek(state.offset, io.SeekStart); err != nil {
		return
	}
	reader := bufio.NewReaderSize(file, 256<<10)
	for {
		line, size, err := readLine(reader, historyLineLimit)
		if err != nil {
			return // A line that is still being written is read next time.
		}
		state.line = state.offset
		state.offset += size
		if line == nil {
			continue
		}
		if id, told := refused(line); log.byID[id] != nil {
			log.byID[id].told = told
			log.told = append(log.told, log.byID[id])
			continue
		}
		for _, found := range readCalls(line, state) {
			found.logged = h.now()
			log.add(found, state)
		}
	}
}

// fullInput reads the input of one call from the history again.
func (c *pastCall) fullInput() (map[string]any, bool) {
	if c.held != nil {
		return c.held, true
	}
	file, err := os.Open(c.path)
	if err != nil {
		return nil, false
	}
	defer file.Close()
	if _, err := file.Seek(c.offset, io.SeekStart); err != nil {
		return nil, false
	}
	line, _, err := readLine(bufio.NewReaderSize(file, 64<<10), historyLineLimit)
	if err != nil || line == nil {
		return nil, false
	}
	for _, found := range readCalls(line, &logFile{client: c.client}) {
		if found.id == c.id && digestOf(found.input) == c.sha {
			return found.input, true
		}
	}
	return nil, false
}

// foundCall is a call as one line of a history holds it.
type foundCall struct {
	pastCall
	cwd   string
	input map[string]any
}

func readCalls(line []byte, state *logFile) []*foundCall {
	if state.client == "codex" {
		return codexLine(line, state)
	}
	return claudeLine(line, state)
}

var denial = regexp.MustCompile(`HELM denied [^:]{1,80}: (.+?): [A-Z_]+ \(receipt: [^()]*?(wpd_[0-9a-f]+)\.json\)`)

// refused reads the hook's refusal out of a line that holds the outcome of a
// call. Claude Code and Codex both hand the agent the hook's own text.
func refused(line []byte) (id string, told refusal) {
	if !bytes.Contains(line, []byte("HELM denied ")) || !bytes.Contains(line, []byte(`"tool_result"`)) && !bytes.Contains(line, []byte(`_call_output"`)) {
		return "", refusal{}
	}
	var entry struct {
		Message struct {
			Content json.RawMessage `json:"content"`
		} `json:"message"`
		Payload struct {
			CallID string          `json:"call_id"`
			Output json.RawMessage `json:"output"`
		} `json:"payload"`
	}
	if json.Unmarshal(line, &entry) != nil {
		return "", refusal{}
	}
	var blocks []struct {
		ID      string          `json:"tool_use_id"`
		Content json.RawMessage `json:"content"`
	}
	id, output := entry.Payload.CallID, entry.Payload.Output
	if json.Unmarshal(entry.Message.Content, &blocks) == nil {
		for _, block := range blocks {
			if bytes.Contains(block.Content, []byte("HELM denied ")) {
				id, output = block.ID, block.Content
			}
		}
	}
	var text string
	if json.Unmarshal(output, &text) != nil {
		var parts []struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(output, &parts)
		for _, part := range parts {
			text += part.Text
		}
	}
	if match := denial.FindStringSubmatch(text); match != nil {
		return id, refusal{decision: match[2], reason: match[1]}
	}
	return "", refusal{}
}

// digestOf is the SHA-256 the hook records for an input.
func digestOf(input map[string]any) string {
	canonical, err := canonicalize.JCS(input)
	if err != nil {
		return ""
	}
	return canonicalize.ComputeArtifactHash(canonical)
}

// readLine returns the next whole line and its size. A line over limit is
// passed over: its size is returned with no content.
func readLine(reader *bufio.Reader, limit int) ([]byte, int64, error) {
	var line []byte
	var size int64
	for {
		piece, err := reader.ReadSlice('\n')
		size += int64(len(piece))
		if size <= int64(limit) {
			line = append(line, piece...)
		} else {
			line = nil
		}
		if err == nil {
			if size > int64(limit) {
				return nil, size, nil
			}
			return line, size, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, size, err
		}
	}
}

func (l *sessionLog) add(found *foundCall, state *logFile) {
	call := &found.pastCall
	call.sha = digestOf(found.input)
	call.verb, call.object, call.whole = summary(call.tool, found.cwd, found.input)
	call.client, call.path, call.offset, call.helper = state.client, state.path, state.line, state.helper
	l.calls = append(l.calls, call)
	if call.id != "" {
		l.byID[call.id] = call
	}
	l.bySHA[call.sha] = append(l.bySHA[call.sha], call)
}

// lookup finds the call a record is about: by the client's own name for it, or
// by the digest of its input, the nearest in time that no other record took.
func (l *sessionLog) lookup(id, sha string, at time.Time) *pastCall {
	if call := l.byID[id]; id != "" && call != nil {
		return call
	}
	var best *pastCall
	for _, call := range l.bySHA[sha] {
		if !call.used && (best == nil || call.at.Sub(at).Abs() < best.at.Sub(at).Abs()) {
			best = call
		}
	}
	return best
}

func decodeInput(raw []byte) map[string]any {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber() // as the hook decodes it
	var input map[string]any
	if decoder.Decode(&input) != nil || input == nil {
		return map[string]any{}
	}
	return input
}

func claudeLine(line []byte, state *logFile) (calls []*foundCall) {
	// Most of a history is output of tools: those lines are passed over unread.
	assistant := bytes.Contains(line, []byte(`"assistant"`)) && bytes.Contains(line, []byte(`"tool_use"`))
	user := !assistant && bytes.Contains(line, []byte(`"user"`)) && !bytes.Contains(line, []byte(`"type":"tool_result"`))
	if !assistant && !user {
		return nil
	}
	var entry struct {
		Type      string    `json:"type"`
		Timestamp time.Time `json:"timestamp"`
		CWD       string    `json:"cwd"`
		IsMeta    bool      `json:"isMeta"`
		Message   struct {
			Content json.RawMessage `json:"content"`
		} `json:"message"`
	}
	if json.Unmarshal(line, &entry) != nil {
		return nil
	}
	var blocks []struct {
		Type  string          `json:"type"`
		Text  string          `json:"text"`
		ID    string          `json:"id"`
		Name  string          `json:"name"`
		Input json.RawMessage `json:"input"`
	}
	if entry.Type == "user" {
		if entry.IsMeta {
			return nil
		}
		var text string
		if json.Unmarshal(entry.Message.Content, &text) != nil {
			if json.Unmarshal(entry.Message.Content, &blocks) != nil {
				return nil
			}
			for _, block := range blocks {
				if block.Type == "text" && text == "" {
					text = block.Text
				}
			}
		}
		if text = personText(text); text != "" {
			state.asked = text
		}
		return nil
	}
	if entry.Type != "assistant" || json.Unmarshal(entry.Message.Content, &blocks) != nil {
		return nil
	}
	for _, block := range blocks {
		if block.Type == "tool_use" {
			calls = append(calls, &foundCall{pastCall: pastCall{id: block.ID, tool: block.Name, at: entry.Timestamp, asked: state.asked}, cwd: entry.CWD, input: decodeInput(block.Input)})
		}
	}
	return calls
}

func codexLine(line []byte, state *logFile) (calls []*foundCall) {
	if !bytes.Contains(line, []byte(`"response_item"`)) || !bytes.Contains(line, []byte(`_call"`)) && !bytes.Contains(line, []byte(`"user"`)) {
		return nil
	}
	var entry struct {
		Timestamp time.Time `json:"timestamp"`
		Payload   struct {
			Type      string `json:"type"`
			Role      string `json:"role"`
			Name      string `json:"name"`
			CallID    string `json:"call_id"`
			Arguments string `json:"arguments"`
			Input     string `json:"input"`
			Content   []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"payload"`
	}
	if json.Unmarshal(line, &entry) != nil {
		return nil
	}
	switch call := entry.Payload; call.Type {
	case "message":
		if call.Role == "user" && len(call.Content) > 0 {
			if text := personText(call.Content[0].Text); text != "" {
				state.asked = text
			}
		}
	case "function_call", "custom_tool_call":
		input := decodeInput([]byte(call.Arguments))
		tool := call.Name
		// Codex names its shell and patch tools for hooks as Bash and
		// apply_patch and sends them one text under command.
		if command, ok := input["cmd"].(string); ok {
			tool, input = "Bash", map[string]any{"command": command}
		}
		if call.Type == "custom_tool_call" {
			input = map[string]any{"command": call.Input}
		}
		calls = append(calls, &foundCall{pastCall: pastCall{id: call.CallID, tool: tool, at: entry.Timestamp, asked: state.asked}, input: input})
	}
	return calls
}

// personText is what a person wrote, without what a client puts around it.
func personText(text string) string {
	text = strings.TrimSpace(text)
	if text == "" || strings.HasPrefix(text, "<") || strings.HasPrefix(text, "[Request interrupted") || strings.HasPrefix(text, "# AGENTS.md") {
		return ""
	}
	first, _, _ := strings.Cut(text, "\n")
	return cut(first, 160)
}

func cut(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	runes := []rune(text)
	if len(runes) <= limit {
		return text
	}
	return strings.TrimSpace(string(runes[:limit])) + "…"
}

func field(input map[string]any, names ...string) string {
	for _, name := range names {
		if text, ok := input[name].(string); ok && text != "" {
			return text
		}
	}
	return ""
}

const objectLimit = 600

// noEffect are the words of a shell call that change nothing about what it does.
var noEffect = []string{"command", "description", "timeout", "run_in_background"}

// summary is describe, short enough for the page. whole says that nothing of
// the call is left out: a person can then judge it by that one line.
func summary(tool, cwd string, input map[string]any) (verb, object string, whole bool) {
	verb, said := describe(tool, cwd, input)
	object = cut(said, objectLimit)
	command, _ := input["command"].(string)
	whole = verb == "" && object == command && command != "" && command == strings.Join(strings.Fields(command), " ") &&
		!strings.ContainsFunc(command, func(r rune) bool { return !unicode.IsPrint(r) })
	for name, value := range input {
		whole = whole && (slices.Contains(noEffect, name) || value == nil || value == "" || value == false)
	}
	return verb, object, whole
}

// describe says a call in one line: a shell command as it stands, another tool
// by what it does to what.
func describe(tool, cwd string, input map[string]any) (verb, object string) {
	path := field(input, "file_path", "path", "notebook_path", "filePath")
	if rel, err := filepath.Rel(cwd, path); err == nil && cwd != "" && filepath.IsAbs(path) && !strings.HasPrefix(rel, "..") {
		path = rel
	}
	switch tool {
	case "Bash", "shell", "terminal", "execute_code":
		return "", field(input, "command", "code")
	case "Read", "read_file":
		return "read", path
	case "Edit", "MultiEdit", "NotebookEdit", "patch":
		return "edit", path
	case "apply_patch":
		return "edit", patchedFiles(field(input, "command", "input", "patch"))
	case "Write", "write_file":
		return "write", path
	case "Glob":
		return "list", field(input, "pattern")
	case "Grep", "search_files":
		return "search", field(input, "pattern", "query")
	case "WebFetch":
		return "open", field(input, "url")
	}
	name := tool
	if rest, ok := strings.CutPrefix(tool, "mcp__"); ok {
		server, act, _ := strings.Cut(rest, "__")
		name = server + " " + act
	}
	keys := make([]string, 0, len(input))
	for key := range input {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		if text, ok := input[key].(string); ok && text != "" {
			return name, text
		}
	}
	return name, ""
}

var patchFile = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete) File: (.+)$`)

func patchedFiles(patch string) string {
	var names []string
	for _, match := range patchFile.FindAllStringSubmatch(patch, 8) {
		names = append(names, match[1])
	}
	return strings.Join(names, ", ")
}
