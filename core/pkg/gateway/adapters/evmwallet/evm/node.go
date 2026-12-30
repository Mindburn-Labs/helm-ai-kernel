package evm

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// maxAnswer bounds one answer of a node.
const maxAnswer = 1 << 20

// Node speaks JSON-RPC to one node. Its URL may hold an access key, so no error
// names it.
type Node struct {
	url    string
	client *http.Client
}

// NewNode returns a client of the node at raw: https, or http on this machine.
func NewNode(raw string) (*Node, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, errors.New("a node is named by its URL")
	}
	ip := net.ParseIP(u.Hostname())
	here := u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()
	if u.Scheme != "https" && (u.Scheme != "http" || !here) {
		return nil, errors.New("a node's URL is https, or http on this machine")
	}
	return &Node{url: raw, client: &http.Client{Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// AnswerError is the node's own refusal: the call reached it.
type AnswerError struct {
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

func (e *AnswerError) Error() string { return "the node answered: " + e.Message }

// Revert is what a contract refused with, when the answer carries it.
func (e *AnswerError) Revert() []byte {
	var s string
	if json.Unmarshal(e.Data, &s) != nil {
		var nested struct {
			Data string `json:"data"`
		}
		_ = json.Unmarshal(e.Data, &nested)
		s = nested.Data
	}
	b, _ := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	return b
}

// Do makes one call and returns its result as the node wrote it. It never
// repeats a call.
func (n *Node) Do(ctx context.Context, method string, params ...any) (json.RawMessage, error) {
	if params == nil {
		params = []any{}
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.url, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("the node's URL is not usable")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.client.Do(req)
	if err != nil {
		return nil, errors.New("the node could not be reached")
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil || len(raw) > maxAnswer {
		return nil, errors.New("the node's answer could not be read whole")
	}
	var answer struct {
		Result json.RawMessage `json:"result"`
		Error  *AnswerError    `json:"error"`
	}
	switch err := json.Unmarshal(raw, &answer); {
	case err != nil:
		return nil, fmt.Errorf("the node answered HTTP %d without JSON-RPC", resp.StatusCode)
	case answer.Error != nil:
		return nil, answer.Error
	case answer.Result == nil:
		return nil, errors.New("the node answered neither a result nor an error")
	}
	return answer.Result, nil
}

// Read makes a call and decodes its result into out. A null result is an error:
// out says nothing then.
func (n *Node) Read(ctx context.Context, out any, method string, params ...any) error {
	raw, err := n.Do(ctx, method, params...)
	if err != nil {
		return err
	}
	if string(raw) == "null" {
		return errors.New("the node has no such thing")
	}
	return json.Unmarshal(raw, out)
}

// Quantity is a number as JSON-RPC writes it: 0x and hexadecimal.
type Quantity uint64

// UnmarshalText implements encoding.TextUnmarshaler.
func (q *Quantity) UnmarshalText(text []byte) error {
	digits, ok := strings.CutPrefix(string(text), "0x")
	v, err := strconv.ParseUint(digits, 16, 64)
	if !ok || err != nil {
		return errors.New("the node wrote no quantity")
	}
	*q = Quantity(v)
	return nil
}

// String writes the number as a node reads it.
func (q Quantity) String() string { return "0x" + strconv.FormatUint(uint64(q), 16) }

// Data is bytes as JSON-RPC writes them.
type Data []byte

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Data) UnmarshalText(text []byte) error {
	digits, ok := strings.CutPrefix(string(text), "0x")
	b, err := hex.DecodeString(digits)
	if !ok || err != nil {
		return errors.New("the node wrote no data")
	}
	*d = b
	return nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (w *Word) UnmarshalText(text []byte) error {
	var d Data
	if err := d.UnmarshalText(text); err != nil || len(d) != len(w) {
		return errors.New("the node wrote no 32-byte word")
	}
	*w = Word(d)
	return nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (a *Address) UnmarshalText(text []byte) error {
	var d Data
	if err := d.UnmarshalText(text); err != nil || len(d) != len(a) {
		return errors.New("the node wrote no address")
	}
	*a = Address(d)
	return nil
}
