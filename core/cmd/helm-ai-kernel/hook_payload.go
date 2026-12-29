// quantum_posture: the oversized payload digest is a classical SHA-256
// commitment to the bytes read.

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/shellscan"
)

// hookMaxInputBytes bounds what the hook reads from standard input. A client
// may run a call whose hook outlives its timeout, so a payload larger than
// this is not read and classified: it is denied with a receipt.
const hookMaxInputBytes = 4 << 20

type preToolPayload struct {
	ToolName       string         `json:"tool_name"`
	ToolNameCamel  string         `json:"toolName"`
	ToolInput      map[string]any `json:"tool_input"`
	ToolInputCamel map[string]any `json:"toolInput"`
	Args           map[string]any `json:"args"`
	SessionID      string         `json:"session_id"`
	CWD            string         `json:"cwd"`
	// ToolUseID is the client's own name for the call, where it sends one.
	ToolUseID string `json:"tool_use_id"`

	scan *hookScan // where the classifier leaves what it read of a command line
	// scripts knows the scripts that run without being judged. The hook sets
	// it; the client has no part in it.
	scripts shellscan.ScriptTrust
	// ownServer reports whether HELM's MCP server is the one setup wrote. The
	// hook sets it; without it no server is exempt.
	ownServer func() bool
}

func (p preToolPayload) runsOwnServer() bool { return p.ownServer != nil && p.ownServer() }

// hookOversizedPayload is what the hook knows of a payload over
// hookMaxInputBytes: the SHA-256 of the bytes it read and how many there
// were, and the tool when the payload named it within its first
// hookOversizedToolScanBytes.
type hookOversizedPayload struct {
	sha256 string
	bytes  int
	tool   string
}

func (*hookOversizedPayload) Error() string { return errHookInputTooLarge.Error() }

func (*hookOversizedPayload) Unwrap() error { return errHookInputTooLarge }

// hookOversizedToolScanBytes is how much of an oversized payload is kept to
// look for the tool name, which clients send ahead of the tool input.
const hookOversizedToolScanBytes = 64 << 10

// hookPayloadReader digests every byte the decoder reads and keeps the first
// hookOversizedToolScanBytes of them.
type hookPayloadReader struct {
	source io.Reader
	digest hash.Hash
	head   bytes.Buffer
	read   int
}

func (r *hookPayloadReader) Read(p []byte) (int, error) {
	n, err := r.source.Read(p)
	if n > 0 {
		r.digest.Write(p[:n])
		if room := hookOversizedToolScanBytes - r.head.Len(); room > 0 {
			r.head.Write(p[:min(n, room)])
		}
		r.read += n
	}
	return n, err
}

// decodePreToolPayload decodes the first JSON value on standard input. It
// reads no further than that value, so a client that leaves standard input
// open gets its answer, and no further than hookMaxInputBytes+1 bytes: a
// payload past the limit is reported as a *hookOversizedPayload.
func decodePreToolPayload(stdin io.Reader) (preToolPayload, error) {
	var payload preToolPayload
	reader := &hookPayloadReader{source: io.LimitReader(stdin, hookMaxInputBytes+1), digest: sha256.New()}
	dec := json.NewDecoder(reader)
	dec.UseNumber()
	var raw json.RawMessage
	err := dec.Decode(&raw)
	if dec.InputOffset() > hookMaxInputBytes || (err != nil && reader.read > hookMaxInputBytes) {
		return preToolPayload{}, &hookOversizedPayload{
			sha256: "sha256:" + hex.EncodeToString(reader.digest.Sum(nil)),
			bytes:  reader.read,
			tool:   payloadToolName(reader.head.Bytes()),
		}
	}
	if err == nil {
		err = readOneWay(raw)
	}
	if err == nil {
		dec = json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		err = dec.Decode(&payload)
	}
	if err == nil {
		err = payload.agrees()
	}
	if err != nil {
		return payload, fmt.Errorf("decode hook payload: %w", err)
	}
	if payload.ToolName == "" {
		payload.ToolName = payload.ToolNameCamel
	}
	if payload.ToolInput == nil {
		payload.ToolInput = payload.ToolInputCamel
	}
	if payload.ToolInput == nil {
		payload.ToolInput = payload.Args
	}
	if payload.ToolInput == nil {
		payload.ToolInput = map[string]any{}
	}
	return payload, nil
}

// agrees refuses a payload that names the tool or its input twice, and not
// alike: the client can run the one that was not judged.
func (p preToolPayload) agrees() error {
	if p.ToolName != "" && p.ToolNameCamel != "" && p.ToolName != p.ToolNameCamel {
		return errors.New("tool_name and toolName differ")
	}
	var first map[string]any
	for _, input := range []map[string]any{p.ToolInput, p.ToolInputCamel, p.Args} {
		switch {
		case input == nil:
		case first == nil:
			first = input
		case !reflect.DeepEqual(first, input):
			return errors.New("the payload has two inputs that differ")
		}
	}
	return nil
}

// readOneWay refuses JSON that two programs can read differently: bytes that are
// no UTF-8, half of a UTF-16 pair, and a member that is there twice. What is
// judged, shown to the person and signed would then not be what the client runs.
func readOneWay(raw []byte) error {
	if !utf8.Valid(raw) {
		return errors.New("the payload is not UTF-8")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		if i++; raw[i] != 'u' {
			continue
		}
		unit := escapedUnit(raw[i-1:])
		if i += 4; !utf16.IsSurrogate(unit) {
			continue
		}
		if utf16.DecodeRune(unit, escapedUnit(raw[i+1:])) == utf8.RuneError {
			return errors.New("the payload has half of a character")
		}
		i += 6
	}
	type level struct {
		names  map[string]bool // of an object, nil for a list
		member bool            // the next token names a member
	}
	var open []level
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	for {
		token, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if n := len(open); n > 0 && open[n-1].member {
			if name, ok := token.(string); ok {
				if n == 1 {
					name = payloadMember(name)
				}
				if open[n-1].names[name] {
					return fmt.Errorf("the payload has the member %.40q twice", name)
				}
				open[n-1].names[name], open[n-1].member = true, false
				continue
			}
		}
		switch token {
		case json.Delim('{'):
			open = append(open, level{names: map[string]bool{}, member: true})
			continue
		case json.Delim('['):
			open = append(open, level{})
			continue
		case json.Delim('}'), json.Delim(']'):
			open = open[:len(open)-1]
		}
		if n := len(open); n > 0 && open[n-1].names != nil {
			open[n-1].member = true
		}
	}
}

// escapedUnit is the UTF-16 unit that "\uXXXX" stands for, or 0.
func escapedUnit(text []byte) rune {
	if len(text) < 6 || text[0] != '\\' || text[1] != 'u' {
		return 0
	}
	unit, err := strconv.ParseUint(string(text[2:6]), 16, 16)
	if err != nil {
		return 0
	}
	return rune(unit)
}

// payloadMember is the member of preToolPayload that a name fills. The decoder
// takes it in upper case and lower case alike.
func payloadMember(name string) string {
	for _, member := range []string{"tool_name", "toolName", "tool_input", "toolInput", "args", "session_id", "cwd", "tool_use_id"} {
		if strings.EqualFold(name, member) {
			return member
		}
	}
	return name
}

// payloadToolName reads the tool name from the start of a payload that may
// be cut off: the top-level tool_name, or toolName when tool_name is absent,
// provided it comes before the first value that does not fit.
func payloadToolName(head []byte) string {
	dec := json.NewDecoder(bytes.NewReader(head))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return ""
	}
	camel := ""
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			break
		}
		key, _ := token.(string)
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			break
		}
		var name string
		if key != "tool_name" && key != "toolName" || json.Unmarshal(value, &name) != nil {
			continue
		}
		if key == "tool_name" {
			return strings.TrimSpace(name)
		}
		camel = strings.TrimSpace(name)
	}
	return camel
}
