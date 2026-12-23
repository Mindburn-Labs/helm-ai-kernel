package hostedauth

import (
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

type noSuchHost struct{}

func (noSuchHost) RoundTrip(request *http.Request) (*http.Response, error) {
	return nil, &net.DNSError{Err: "no such host", Name: request.URL.Hostname(), IsNotFound: true}
}

func TestConnectSaysThatItNeedsAControlPlane(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("HELM_CONTROL_PLANE_URL", "")
	client := &http.Client{Transport: noSuchHost{}}

	_, err := RunConnect(ConnectOptions{HTTPClient: client})
	if err == nil || !strings.Contains(err.Error(), "HELM_CONTROL_PLANE_URL") || !strings.Contains(err.Error(), "helm-ai-kernel setup") {
		t.Fatalf("default control plane: %v", err)
	}
	_, err = RunConnect(ConnectOptions{HTTPClient: client, CloudBaseURL: "https://helm.example.test"})
	if err == nil || strings.Contains(err.Error(), "HELM_CONTROL_PLANE_URL") {
		t.Fatalf("own control plane: %v", err)
	}
}

// login and control-plane pair send their requests over the default transport.
func TestLoginAndPairSayThatTheyNeedAControlPlane(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("HELM_CONTROL_PLANE_URL", "")
	original := http.DefaultTransport
	http.DefaultTransport = noSuchHost{}
	t.Cleanup(func() { http.DefaultTransport = original })

	_, pairErr := discoverWorkspace(resolveControlPlaneURL(""), "token")
	for command, err := range map[string]error{
		"login": RunLogin(LoginOptions{Email: "user@example.test", Password: "test-password", Stdout: io.Discard, Stderr: io.Discard}),
		"pair":  pairErr,
	} {
		if err == nil || !strings.Contains(err.Error(), "HELM_CONTROL_PLANE_URL") {
			t.Errorf("%s: %v", command, err)
		}
	}
}
