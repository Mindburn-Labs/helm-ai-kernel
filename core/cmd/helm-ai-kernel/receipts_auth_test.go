package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const receiptsAuthTestKey = "synthetic-receipts-client-key"

// newReceiptsAuthServer answers the three receipt routes the way serve does: no
// admin key is a 401, and another tenant is a 403.
func newReceiptsAuthServer(t *testing.T) {
	t.Helper()
	const receipt = `{"receipt_id":"rcpt-1","status":"DENY","executor_id":"agent-1","lamport_clock":7,"timestamp":"2026-01-02T03:04:05Z"}`
	authenticated := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+receiptsAuthTestKey {
				// A server may reflect the credential that it refused.
				http.Error(w, "refused "+r.Header.Get("Authorization"), http.StatusUnauthorized)
				return
			}
			if r.Header.Get(tenantHeader) != "tenant-1" || r.Header.Get(principalHeader) != "principal-1" {
				http.Error(w, "wrong scope", http.StatusForbidden)
				return
			}
			next(w, r)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/receipts", authenticated(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"receipts":[%s],"count":1,"next_cursor":"","has_more":false}`, receipt)
	}))
	mux.HandleFunc("GET /api/v1/receipts/{id}", authenticated(func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") != "rcpt-1" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, receipt)
	}))
	mux.HandleFunc("GET /api/v1/receipts/tail", authenticated(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("agent") != "session-1" || r.Header.Get("Accept") != "text/event-stream" {
			http.Error(w, "unexpected tail request", http.StatusBadRequest)
			return
		}
		fmt.Fprintf(w, "id: 7\nevent: receipt\ndata: %s\n\n", receipt)
	}))
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	t.Setenv("HELM_URL", server.URL)
	t.Setenv("HELM_ADMIN_API_KEY", receiptsAuthTestKey)
	t.Setenv("HELM_RUNTIME_TENANT_ID", "tenant-1")
	t.Setenv("HELM_RUNTIME_PRINCIPAL_ID", "principal-1")
	t.Setenv("HELM_RUNTIME_WORKSPACE_ID", "")
}

func runReceiptsClient(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	code, stdout, stderr := runCLI(t, "receipts", args...)
	if strings.Contains(stdout+stderr, receiptsAuthTestKey) {
		t.Fatalf("receipts %v printed the admin key", args)
	}
	return code, stdout, stderr
}

func TestReceiptsClientCommandsAuthenticate(t *testing.T) {
	newReceiptsAuthServer(t)
	for name, test := range map[string]struct {
		args []string
		want string
	}{
		"show":                  {[]string{"show", "rcpt-1"}, `"receipt_id":"rcpt-1"`},
		"show, documented form": {[]string{"show", "rcpt-1", "--format", "json"}, `"receipt_id": "rcpt-1"`},
		"show, flags first":     {[]string{"show", "--json", "rcpt-1"}, `"receipt_id": "rcpt-1"`},
		"show, id flag":         {[]string{"show", "--id", "rcpt-1", "--json"}, `"receipt_id": "rcpt-1"`},
		"tail":                  {[]string{"tail", "--agent", "session-1"}, "agent-1 · DENY · lamport 7 · rcpt-1"},
		"tail json":             {[]string{"tail", "--agent", "session-1", "--json"}, `"receipt_id":"rcpt-1"`},
		"export":                {[]string{"export", "--ndjson"}, `"receipt_id":"rcpt-1"`},
	} {
		t.Run(name, func(t *testing.T) {
			code, stdout, stderr := runReceiptsClient(t, test.args...)
			if code != 0 || !strings.Contains(stdout, test.want) {
				t.Fatalf("exit=%d stdout=%s stderr=%s", code, stdout, stderr)
			}
		})
	}
}

func TestReceiptsTailNamesTheSessionThatItWaitsFor(t *testing.T) {
	newReceiptsAuthServer(t)
	if _, _, stderr := runReceiptsClient(t, "tail", "--agent", "session-1"); !strings.Contains(stderr, `Waiting for receipts of session "session-1"`) {
		t.Fatalf("stderr=%s", stderr)
	}
	// JSON output stays quiet for a program that reads it.
	if _, _, stderr := runReceiptsClient(t, "tail", "--agent", "session-1", "--json"); stderr != "" {
		t.Fatalf("stderr=%s", stderr)
	}
}

func TestReceiptsClientCommandsReadThePrivateKeyFile(t *testing.T) {
	newReceiptsAuthServer(t)
	t.Setenv("HELM_ADMIN_API_KEY", "")
	keyFile := filepath.Join(t.TempDir(), "admin.key")
	if err := os.WriteFile(keyFile, []byte(receiptsAuthTestKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"show", "rcpt-1", "--api-key-file", keyFile},
		{"tail", "--agent", "session-1", "--api-key-file", keyFile},
		{"export", "--ndjson", "--api-key-file", keyFile},
	} {
		if code, stdout, stderr := runReceiptsClient(t, args...); code != 0 || !strings.Contains(stdout, "rcpt-1") {
			t.Fatalf("%v: exit=%d stdout=%s stderr=%s", args, code, stdout, stderr)
		}
	}
}

func TestReceiptsClientFailuresNameTheNextStep(t *testing.T) {
	newReceiptsAuthServer(t)
	commands := map[string][]string{
		"show":   {"show", "rcpt-1"},
		"tail":   {"tail", "--agent", "session-1"},
		"export": {"export", "--ndjson"},
	}
	for name, failure := range map[string]struct {
		variable, value, want string
	}{
		"no key":          {"HELM_ADMIN_API_KEY", "", "HELM_ADMIN_API_KEY"},
		"wrong key":       {"HELM_ADMIN_API_KEY", "another-key", "HTTP 401; the server did not accept the admin key"},
		"no tenant":       {"HELM_RUNTIME_TENANT_ID", "", "HELM_RUNTIME_TENANT_ID"},
		"another tenant":  {"HELM_RUNTIME_TENANT_ID", "tenant-2", "HTTP 403; the tenant, principal or workspace"},
		"plain http host": {"HELM_URL", "http://192.0.2.1:7714", "use https or loopback http"},
	} {
		for command, args := range commands {
			t.Run(name+"/"+command, func(t *testing.T) {
				t.Setenv(failure.variable, failure.value)
				code, stdout, stderr := runReceiptsClient(t, args...)
				if code == 0 || !strings.Contains(stdout+stderr, failure.want) {
					t.Fatalf("exit=%d stdout=%s stderr=%s", code, stdout, stderr)
				}
			})
		}
	}
}

func TestReceiptsClientCommandsReadTheServerFlagLikeV0140(t *testing.T) {
	newReceiptsAuthServer(t)
	for name, test := range map[string]struct {
		server     string
		show, tail int
	}{
		"empty is the default server": {"", 0, 0},
		"no URL is a usage error":     {"http://[::1", 2, 2},
	} {
		t.Run(name, func(t *testing.T) {
			if code, stdout, stderr := runReceiptsClient(t, "show", "rcpt-1", "--server", test.server); code != test.show {
				t.Errorf("show: exit=%d stdout=%s stderr=%s", code, stdout, stderr)
			}
			if code, stdout, stderr := runReceiptsClient(t, "tail", "--agent", "session-1", "--server", test.server); code != test.tail {
				t.Errorf("tail: exit=%d stdout=%s stderr=%s", code, stdout, stderr)
			}
		})
	}
	if code, stdout, stderr := runReceiptsClient(t, "export", "--ndjson", "--server", ""); code != 0 {
		t.Errorf("export: exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
}

func TestReceiptsShowKeepsItsReportShape(t *testing.T) {
	newReceiptsAuthServer(t)
	code, stdout, stderr := runReceiptsClient(t, "show", "rcpt-missing", "--json")
	var report map[string]any
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("invalid report: %v\n%s", err, stdout)
	}
	if code != 1 || stderr != "" || report["status"] != "FAIL" || report["message"] != "API request returned HTTP 404" || report["server"] == "" {
		t.Fatalf("exit=%d report=%v stderr=%s", code, report, stderr)
	}
	if code, _, stderr := runReceiptsClient(t, "show", "rcpt-1", "rcpt-2"); code != 2 || !strings.Contains(stderr, "unexpected argument: rcpt-2") {
		t.Fatalf("exit=%d stderr=%s", code, stderr)
	}
}

// The key goes to the configured server only: a redirect is an error. A plain
// client would forward the header to another port of the same host.
func TestReceiptsClientCommandsRefuseARedirect(t *testing.T) {
	newReceiptsAuthServer(t)
	var followed atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed.Add(1) }))
	t.Cleanup(other.Close)
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirect.Close)
	t.Setenv("HELM_URL", redirect.URL)
	for _, args := range [][]string{{"show", "rcpt-1"}, {"tail", "--agent", "session-1"}, {"export", "--ndjson"}} {
		code, stdout, stderr := runReceiptsClient(t, args...)
		if code == 0 || !strings.Contains(stdout+stderr, "HTTP 307") {
			t.Fatalf("%v: exit=%d stdout=%s stderr=%s", args, code, stdout, stderr)
		}
	}
	if followed.Load() != 0 {
		t.Fatalf("the redirect was followed %d times", followed.Load())
	}
}

// A server that reflects the key must not get it printed. runReceiptsClient
// fails the test when the key is in the output.
func TestReceiptsTailAndShowDoNotPrintAReflectedKey(t *testing.T) {
	newReceiptsAuthServer(t)
	for name, body := range map[string]string{
		"plain":   `{"receipt_id":"` + receiptsAuthTestKey + `"}`,
		"escaped": `{"receipt_id":"\u0073` + receiptsAuthTestKey[1:] + `"}`,
		"no JSON": "refused " + receiptsAuthTestKey,
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/tail") {
					fmt.Fprintf(w, "data: %s\n\n", body)
					return
				}
				fmt.Fprint(w, body)
			}))
			t.Cleanup(server.Close)
			t.Setenv("HELM_URL", server.URL)
			for _, args := range [][]string{{"tail", "--agent", "session-1"}, {"tail", "--agent", "session-1", "--json"}, {"show", "rcpt-1", "--json"}} {
				if code, stdout, stderr := runReceiptsClient(t, args...); code == 0 {
					t.Fatalf("%v: exit=%d stdout=%s stderr=%s", args, code, stdout, stderr)
				}
			}
		})
	}
}
