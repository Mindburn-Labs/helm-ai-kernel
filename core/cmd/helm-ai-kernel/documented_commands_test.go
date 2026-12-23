// quantum_posture: these tests read classical Ed25519 receipts; they add no
// post-quantum assurance.
package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// These tests cover the commands that the README and the Quickstart give to a
// new user: each one works as written, or its failure names the next step.

func TestMCPHelpListsTheSubcommands(t *testing.T) {
	bareCode, _, bare := runCLI(t, "mcp")
	require.Equal(t, 2, bareCode)
	code, help, _ := runCLI(t, "mcp", "--help")
	require.Equal(t, 0, code)
	require.True(t, strings.HasPrefix(help, bare), "mcp --help:\n%s\nmcp:\n%s", help, bare)
	require.Contains(t, help, "authorize-call Authorize a tools/call before dispatch")
}

func TestMCPServeOnABusyPortNamesTheNextStep(t *testing.T) {
	isolateDiscoverabilityTest(t)
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer busy.Close()
	code, stdout, stderr := runCLI(t, "mcp", "serve", "--transport", "http",
		"--port", strconv.Itoa(busy.Addr().(*net.TCPAddr).Port), "--data-dir", t.TempDir())
	require.Equal(t, 2, code, stderr)
	require.NotContains(t, stdout, "Serving")
	require.Contains(t, stderr, "--port")
}

func TestServeOnABusyHealthPortWarnsAndServes(t *testing.T) {
	for _, format := range []string{"text", "json"} {
		t.Run(format, func(t *testing.T) {
			isolateDiscoverabilityTest(t)
			t.Setenv("HELM_LOG_FORMAT", format)
			t.Setenv("HELM_ADMIN_API_KEY", testAdminAPIKey)
			t.Setenv(serviceAPIKeyEnv, "service-serve-test")
			t.Cleanup(func() { SetPrincipalBindingStore(nil) })
			busy, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer busy.Close()
			t.Setenv("HELM_HEALTH_PORT", strconv.Itoa(busy.Addr().(*net.TCPAddr).Port))

			port := freeServeTestPort(t)
			var stderr bytes.Buffer
			ready, exit, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
			go func() {
				done <- runServerWithOptions(serverOptions{
					Mode: "serve", BindAddr: "127.0.0.1", Port: port, DataDir: t.TempDir(),
					OnReady: func(string, int) error { close(ready); return nil }, RuntimeExit: exit,
					Stdout: io.Discard, Stderr: &stderr,
				})
			}()
			select {
			case <-ready:
			case err := <-done:
				t.Fatalf("serve exited: %v\n%s", err, stderr.String())
			case <-time.After(60 * time.Second):
				t.Fatal("serve was not ready within 60s")
			}
			response, err := http.Get("http://127.0.0.1:" + strconv.Itoa(port) + "/healthz")
			require.NoError(t, err)
			response.Body.Close()
			close(exit)
			require.NoError(t, <-done)
			require.Contains(t, stderr.String(), "health server failed")
			require.Contains(t, stderr.String(), "set HELM_HEALTH_PORT to a free port")
		})
	}
}

func TestVerifyWritesNoColourOutsideATerminal(t *testing.T) {
	receipt, key, _ := persistEvaluateReceiptFile(t)
	code, stdout, stderr := runCLI(t, "verify", "receipt", "--receipt", receipt, "--trusted-public-key-file", key)
	require.Equal(t, 0, code, stderr)
	require.Contains(t, stdout, "ADMISSIBLE")
	require.NotContains(t, stdout, "\x1b[")
}

func TestDevAcceptsWhatInitWrites(t *testing.T) {
	isolateDiscoverabilityTest(t)
	t.Chdir(t.TempDir())
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer busy.Close()
	port := strconv.Itoa(busy.Addr().(*net.TCPAddr).Port)

	code, _, stderr := runCLI(t, "dev", "--port", port)
	require.Equal(t, 2, code)
	require.Contains(t, stderr, "helm-ai-kernel init")

	code, _, stderr = runCLI(t, "init")
	require.Equal(t, 0, code, stderr)
	// The busy port stops the gateway, so getting that far proves the config.
	code, _, stderr = runCLI(t, "dev", "--port", port)
	require.Equal(t, 2, code, stderr)
	require.Contains(t, stderr, "mcp serve cannot start")
}

func TestScanSaysHowToBuildTheRiskScan(t *testing.T) {
	for _, args := range [][]string{{"scan"}, {"verify-scan"}, {"scan", "--help"}} {
		_, stdout, stderr := runCLI(t, args[0], args[1:]...)
		require.Contains(t, stdout+stderr, `tools/riskscan && GOWORK=off go build -o "$(go env GOPATH)/bin/helm-risk-scan" .`, args)
	}
	var frontDoor bytes.Buffer
	printFrontDoor(&frontDoor)
	require.NotContains(t, frontDoor.String(), "helm-risk-scan")
}

func TestSkillsSearchSaysThatItNeedsTheSourceRepository(t *testing.T) {
	t.Chdir(t.TempDir())
	code, _, stderr := runCLI(t, "skills", "search", "--json")
	require.Equal(t, 1, code)
	require.Contains(t, stderr, "git clone https://github.com/Mindburn-Labs/helm-ai-kernel")
}

// callFileRead runs one tools/call through `mcp serve --transport stdio`.
func callFileRead(t *testing.T, path string, extra ...string) (result map[string]any, text, stderr string) {
	t.Helper()
	t.Setenv("HELM_PRODUCTION", "0")
	t.Setenv("HELM_RECEIPT_PROFILE", "classical")
	input := filepath.Join(t.TempDir(), "stdin")
	require.NoError(t, os.WriteFile(input, mcpReceiptTestRPC(t, "file_read", map[string]any{"path": path}), 0o600))
	stdin, err := os.Open(input)
	require.NoError(t, err)
	defer stdin.Close()
	original := os.Stdin
	os.Stdin = stdin
	defer func() { os.Stdin = original }()
	code, stdout, stderr := runCLI(t, "mcp", append([]string{"serve", "--transport", "stdio", "--data-dir", t.TempDir()}, extra...)...)
	require.Equal(t, 0, code, stderr)
	result = mcpReceiptTestResult(t, []byte(stdout))
	content, err := json.Marshal(result["content"])
	require.NoError(t, err)
	return result, string(content), stderr
}

func TestMCPFileReadWithoutAPolicyNamesReasonAndNextStep(t *testing.T) {
	target := filepath.Join(t.TempDir(), "note.txt")
	require.NoError(t, os.WriteFile(target, []byte("private text"), 0o600))
	result, text, stderr := callFileRead(t, target)
	require.Equal(t, true, result["isError"])
	require.NotContains(t, text, "private text")
	require.Contains(t, text, "Reason code: NO_POLICY_DEFINED")
	require.Contains(t, text, "docs/guides/deny-reason-codes.md")
	require.Contains(t, stderr, "--policy <file>")
}

func TestMCPFileReadReportsRedactions(t *testing.T) {
	policy, _ := writeMountedServePolicyFixture(t, t.TempDir(), `{"pack_id":"first-hour","version":1,"runtime_actions":[{"action":"file_read","expression":"true"}]}`)
	t.Chdir(t.TempDir())
	require.NoError(t, os.WriteFile("note.txt", []byte("nothing private"), 0o600))
	result, text, _ := callFileRead(t, "note.txt", "--policy", policy)
	require.Equal(t, false, result["isError"], text)
	require.Contains(t, text, "nothing private")
	require.NotContains(t, text, "HELM replaced")
	require.NotContains(t, result, "redactions")

	require.NoError(t, os.WriteFile("note.txt", []byte("call +1 415 555 2671"), 0o600))
	result, text, _ = callFileRead(t, "note.txt", "--policy", policy)
	require.Contains(t, text, "call [REDACTED_PHONE]")
	require.Contains(t, text, "HELM replaced values that look like personal data (phone) in this result")
	require.Equal(t, []any{"phone"}, result["redactions"])
}
