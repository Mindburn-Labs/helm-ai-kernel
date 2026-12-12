package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRetiredLaunchpadHasNoAPIHandlers(t *testing.T) {
	srv := newTestServer(t)
	for _, suffix := range []string{"apps", "plan", "launch", "launches", "launches/example/execute", "launches/example/delete"} {
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
			req := httptest.NewRequest(method, "/api/v1/launchpad/"+suffix, nil)
			if _, pattern := srv.mux.Handler(req); pattern != "" {
				t.Errorf("%s %s still handled by %q", method, req.URL.Path, pattern)
			}
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s %s: got %d, want 404", method, req.URL.Path, rec.Code)
			}
		}
	}
}
