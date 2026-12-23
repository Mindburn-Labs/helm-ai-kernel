package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// surfaceInspectOptions uses the same private credential file, bearer auth,
// URL validation and redirect policy as watch. Scope headers are assertions
// that the server must authenticate; they do not grant authority in the CLI.
type surfaceInspectOptions struct {
	server, apiKeyFile           string
	tenant, principal, workspace string
}

func registerSurfaceInspectFlags(cmd *flag.FlagSet, tenantScoped bool) *surfaceInspectOptions {
	options := &surfaceInspectOptions{}
	cmd.StringVar(&options.server, "server", defaultReceiptsServer(), "HELM server URL (HELM_URL)")
	cmd.StringVar(&options.apiKeyFile, "api-key-file", "", "Private admin API key file (defaults to HELM_ADMIN_API_KEY)")
	if tenantScoped {
		cmd.StringVar(&options.tenant, "tenant", os.Getenv(runtimeTenantIDEnv), "Tenant binding (HELM_RUNTIME_TENANT_ID)")
		cmd.StringVar(&options.principal, "principal", os.Getenv(runtimePrincipalIDEnv), "Principal binding (HELM_RUNTIME_PRINCIPAL_ID)")
		cmd.StringVar(&options.workspace, "workspace", os.Getenv(runtimeWorkspaceIDEnv), "Workspace binding (HELM_RUNTIME_WORKSPACE_ID)")
	}
	return options
}

// displayServer never copies URL credentials, query values or fragments to an
// inspect report, including when the URL is invalid and no request is made.
func (o *surfaceInspectOptions) displayServer() string {
	client, err := newApprovalHTTPClient(o.server, "")
	if err != nil {
		return "[invalid server URL]"
	}
	return client.baseURL.Scheme + "://" + client.baseURL.Host
}

// errSurfaceServerURL marks a server URL that the client refuses, so a command
// can report it as a usage error.
var errSurfaceServerURL = errors.New("invalid server URL; use https or loopback http without credentials, query or fragment")

// newRequest builds one authenticated request. The returned client holds the
// key and refuses redirects; no error from here repeats the key or its path.
func (o *surfaceInspectOptions) newRequest(ctx context.Context, method, path string, query url.Values, body any, tenantScoped bool) (*http.Request, *approvalHTTPClient, error) {
	key, err := resolveWatchAPIKey(o.apiKeyFile)
	if err != nil {
		// File errors can include a sensitive path; never echo it or the key.
		return nil, nil, errors.New("admin credential unavailable; set HELM_ADMIN_API_KEY or use a private --api-key-file (a local serve writes the key to admin.key in its data directory)")
	}
	client, err := newApprovalHTTPClient(o.server, key)
	if err != nil {
		return nil, nil, errSurfaceServerURL
	}
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, nil, errors.New("cannot encode API request")
		}
		reader = bytes.NewReader(data)
	}
	endpoint := client.baseURL.JoinPath(path)
	endpoint.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, method, endpoint.String(), reader)
	if err != nil {
		return nil, nil, errors.New("cannot construct API request")
	}
	if tenantScoped {
		if strings.TrimSpace(o.tenant) == "" || strings.TrimSpace(o.principal) == "" {
			return nil, nil, errors.New("receipt inspection requires --tenant and --principal or HELM_RUNTIME_TENANT_ID and HELM_RUNTIME_PRINCIPAL_ID")
		}
		req.Header.Set(tenantHeader, o.tenant)
		req.Header.Set(principalHeader, o.principal)
		if o.workspace != "" {
			req.Header.Set(workspaceHeader, o.workspace)
		}
	}
	req.Header.Set("Authorization", "Bearer "+client.apiKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, client, nil
}

// surfaceStatusError reports only the status code: a server may reflect
// credentials in its error body. For a refused credential or scope it names the
// setting to correct.
func surfaceStatusError(status int) error {
	switch status {
	case http.StatusUnauthorized:
		return errors.New("API request returned HTTP 401; the server did not accept the admin key")
	case http.StatusForbidden:
		return errors.New("API request returned HTTP 403; the tenant, principal or workspace is not the one that the server is configured for")
	default:
		return fmt.Errorf("API request returned HTTP %d", status)
	}
}

func (o *surfaceInspectOptions) request(method, path string, query url.Values, body any, tenantScoped bool, out any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()
	req, client, err := o.newRequest(ctx, method, path, query, body, tenantScoped)
	if err != nil {
		return err
	}
	resp, err := client.httpClient.Do(req)
	if err != nil {
		return errors.New("API request unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// Redirects are rejected by the shared watch transport and end here.
		return surfaceStatusError(resp.StatusCode)
	}
	const maxResponseBytes = 1 << 20
	payload, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(payload) > maxResponseBytes {
		return errors.New("API response incomplete or too large")
	}
	var document any
	if json.Unmarshal(payload, &document) != nil {
		return errors.New("API response is not a JSON document")
	}
	if surfaceResponseContainsCredential(document, client.apiKey) {
		return errors.New("API response contains credential material")
	}
	if json.Unmarshal(payload, out) != nil {
		return errors.New("API response does not match the expected schema")
	}
	return nil
}

func surfaceResponseContainsCredential(value any, key string) bool {
	switch v := value.(type) {
	case string:
		return strings.Contains(v, key)
	case []any:
		for _, item := range v {
			if surfaceResponseContainsCredential(item, key) {
				return true
			}
		}
	case map[string]any:
		for name, item := range v {
			if strings.Contains(name, key) || surfaceResponseContainsCredential(item, key) {
				return true
			}
		}
	}
	return false
}

// These endpoints perform a fresh check for each request. Permit a minute of
// clock skew between the client and server, but never reuse an old observation
// or accept a timestamp substantially in the future as current readiness.
func surfaceCheckIsCurrent(checkedAt, started time.Time) bool {
	return !checkedAt.IsZero() && !checkedAt.Before(started.Add(-time.Minute)) && !checkedAt.After(time.Now().Add(time.Minute))
}
