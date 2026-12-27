package runtime

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/golang-jwt/jwt/v5"

	gatewayv1 "github.com/Mindburn-Labs/helm-ai-kernel/sdk/go/gen/helm/gateway/v1"
)

// The process gives a tenant that registers the limits of its own settings.
func TestPostgresTheProcessSetsTheTenantsLimits(t *testing.T) {
	base := os.Getenv("HELM_TEST_POSTGRES_URL")
	if base == "" {
		t.Skip("set HELM_TEST_POSTGRES_URL to run the tenant limit proof")
	}
	admin, err := sqlOpen(base)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close() }()
	schema := fmt.Sprintf("helm_tenant_limit_%d", time.Now().UnixNano())
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(`DROP SCHEMA ` + schema + ` CASCADE`) })
	database, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	q := database.Query()
	q.Set("search_path", schema)
	database.RawQuery = q.Encode()

	identity, sign := jwksServer(t)
	values := with(identity, map[string]string{envDatabaseURL: database.String(), envTenantLifetimeUSD: "150", envTenantMonthlyUSD: "60"})
	if err := Run(t.Context(), []string{"migrate"}, env(values), io.Discard); err != nil {
		t.Fatal(err)
	}
	api := freeAddress(t)
	startServe(t, []string{"--dev-insecure-listen", api}, values)
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	client := gatewayv1.NewAuthorityAdminServiceClient(&http.Client{Transport: &http.Transport{Protocols: protocols}}, "http://"+api, connect.WithGRPC())
	req := connect.NewRequest(&gatewayv1.EnsurePrincipalsRequest{Principals: []*gatewayv1.PrincipalSpec{
		{PrincipalId: "cp-provision", Kind: gatewayv1.PrincipalKind_PRINCIPAL_KIND_SERVICE}}})
	req.Header().Set("Authorization", "Bearer "+sign("helm-gateway:test", time.Minute, nil, jwt.MapClaims{"sub": "cp-provision", "scope": "helm.gateway.provision"}))
	if _, err := client.EnsurePrincipals(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := admin.QueryRow(`SELECT string_agg(window_kind || ' ' || limit_value, ', ' ORDER BY window_kind) FROM ` + schema + `.authority_limits
		WHERE tenant_id = 'tenant-a' AND mandate_id IS NULL AND unit = 'usd_micros' AND measure = 'sum'`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "month 60000000, none 150000000" {
		t.Fatalf("the new tenant's limits = %s", got)
	}
}
