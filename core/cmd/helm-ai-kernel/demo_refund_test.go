package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	helmcrypto "github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/crypto"
)

func TestDemoEmployeeRefund(t *testing.T) {
	signer, err := helmcrypto.NewEd25519Signer("demo-test")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerDemoRoutes(mux, &Services{ReceiptSigner: signer})
	for _, tc := range []struct {
		name, limit, amount, verdict string
	}{
		{"disabled", "", "1", ""},
		{"invalid limit", "abc", "1", ""},
		{"fractional cents", "100", "1.5", ""},
		{"zero amount", "100", "0", ""},
		{"above maximum", "100", "10000001", ""},
		{"below", "100", "99", "ALLOW"},
		{"equal", "100", "100", "ESCALATE"},
		{"above", "100", "101", "ESCALATE"},
		{"manual only", "0", "1", "ESCALATE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var path string
			if tc.limit != "" {
				path = filepath.Join(t.TempDir(), "limit")
				if err := os.WriteFile(path, []byte(tc.limit), 0600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("HELM_SAMPLE_REFUND_LIMIT", path)
			// A caller cannot raise the limit by passing its own value.
			body := `{"action_id":"employee_refund","args":{"limit_cents":500,"amount_cents":` + tc.amount + `}}`
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/demo/run", strings.NewReader(body)))
			if tc.verdict == "" {
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("got status %d, want 400", rec.Code)
				}
				return
			}
			var result struct {
				Verdict string `json:"verdict"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if rec.Code != http.StatusOK || result.Verdict != tc.verdict {
				t.Fatalf("got %d %q, want 200 %q", rec.Code, result.Verdict, tc.verdict)
			}
		})
	}
}
