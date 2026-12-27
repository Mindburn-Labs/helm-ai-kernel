package github

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

func TestWindowedPublisherChecksBothReadsAndClosesItsPool(t *testing.T) {
	for _, changedHead := range []bool{false, true} {
		t.Run(fmt.Sprintf("changed_head_%v", changedHead), func(t *testing.T) {
			sha := strings.Repeat("a", 40)
			advertised := sha
			if changedHead {
				advertised = strings.Repeat("b", 40)
			}
			var checked, posts atomic.Int32
			bothReads := make(chan struct{})
			closed := make(chan struct{}, 4)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 1 {
					t.Errorf("unexpected protocol %s", r.Proto)
				}
				head := strings.Contains(r.URL.Path, "/git/ref/")
				open := r.URL.Query().Get("state") == "open"
				switch {
				case head || open:
					if checked.Add(1) == 2 {
						close(bothReads)
					}
					select {
					case <-bothReads:
					case <-r.Context().Done():
						return
					}
					if head {
						fmt.Fprintf(w, `{"ref":"refs/heads/topic","object":{"type":"commit","sha":%q}}`, advertised)
					} else {
						fmt.Fprint(w, "[]")
					}
				case r.Method == http.MethodPost:
					if changedHead || checked.Load() != 2 {
						t.Error("write before both verified preconditions")
					}
					posts.Add(1)
					w.WriteHeader(http.StatusCreated)
					fmt.Fprint(w, "{}")
				case r.URL.Query().Get("state") == "all":
					fmt.Fprintf(w, `[{"number":7,"title":"Review","draft":true,"state":"open","head":{"ref":"topic","sha":%q,"repo":{"full_name":"o/r"}},"base":{"ref":"main"}}]`, sha)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					http.NotFound(w, r)
				}
			}))
			server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateClosed {
					closed <- struct{}{}
				}
			}
			server.EnableHTTP2 = true
			server.StartTLS()
			defer server.Close()
			transport := WindowedTransport(server.Client().Transport.(*http.Transport))
			var diagnostics bytes.Buffer
			adapter := New(WithBaseURL(server.URL), WithWindowedPublisher(transport, slog.New(slog.NewJSONHandler(&diagnostics, nil))))
			client := &client{a: adapter, repo: repository{Owner: "o", Name: "r"}, creds: staticToken("secret-test-token"), token: "secret-test-token"}
			args := pullRequestArgs{Head: "topic", Base: "main", HeadSHA: sha, Draft: true, Title: "Review", Body: "private-body"}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			result := client.dispatchPullRequest(ctx, args)
			if changedHead {
				if result.Status != adapters.DispatchNotSent || posts.Load() != 0 {
					t.Fatalf("changed head: %+v, posts %d", result, posts.Load())
				}
			} else {
				if result.Status != adapters.DispatchSent || posts.Load() != 1 {
					t.Fatalf("valid head: %+v, posts %d", result, posts.Load())
				}
				observed := client.observePullRequest(ctx, args)
				if observed.Outcome != adapters.OutcomeSucceeded || observed.Observation.GitHubPullRequest.Number != 7 {
					t.Fatalf("unconfirmed readback: %+v", observed)
				}
			}
			for range 2 {
				select {
				case <-closed:
				case <-ctx.Done():
					t.Fatal("idle provider connection survived the operation")
				}
			}
			var createResponses int
			for _, line := range strings.Split(strings.TrimSpace(diagnostics.String()), "\n") {
				var event struct {
					Operation string
					Status    int
					Start     int64 `json:"start_ns"`
					End       int64 `json:"end_ns"`
				}
				if err := json.Unmarshal([]byte(line), &event); err != nil || event.Start <= 0 || event.End < event.Start {
					t.Fatalf("invalid request trace %s", line)
				}
				if event.Operation == "create_pull" && event.Status == http.StatusCreated {
					createResponses++
				}
			}
			if createResponses != int(posts.Load()) || strings.Contains(diagnostics.String(), client.token) || strings.Contains(diagnostics.String(), args.Body) {
				t.Fatal("unexpected publisher diagnostics")
			}
		})
	}
}
