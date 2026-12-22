package main

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	mcppkg "github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/mcp"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/postgresmigration"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/receiptverify"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/store"
	"github.com/stretchr/testify/require"
)

// This proof uses the owner credential only for isolated fixture migration.
// MCP connects as a separate non-owner, non-superuser login under FORCE RLS.
func TestMCPPostgresReceiptsSurviveRestartAndFailClosed(t *testing.T) {
	base := os.Getenv("HELM_TEST_POSTGRES_URL")
	if base == "" {
		t.Skip("set HELM_TEST_POSTGRES_URL to run the MCP Postgres receipt proof")
	}
	ctx := context.Background()
	schema := fmt.Sprintf("mcp_receipts_%d", time.Now().UnixNano())
	role := schema + "_runtime"
	admin, err := sql.Open("postgres", base)
	require.NoError(t, err)
	t.Cleanup(func() { _ = admin.Close() })
	_, err = admin.ExecContext(ctx, `CREATE SCHEMA `+schema)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = admin.ExecContext(ctx, `DROP SCHEMA `+schema+` CASCADE`)
		_, _ = admin.ExecContext(ctx, `DROP ROLE IF EXISTS `+role)
	})
	ownerURL, err := url.Parse(base)
	require.NoError(t, err)
	query := ownerURL.Query()
	query.Set("search_path", schema)
	ownerURL.RawQuery = query.Encode()
	owner, err := sql.Open("postgres", ownerURL.String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = owner.Close() })
	t.Setenv(kernelPostgresInsecureEnv, "1")
	t.Setenv("HELM_ENV", "test")
	t.Setenv("HELM_PROFILE", "test")
	t.Setenv("HELM_PRODUCTION", "0")
	t.Setenv("HELM_MIGRATION_DATABASE_URL", "")
	t.Setenv("HELM_RECEIPT_PROFILE", "classical")
	t.Setenv(emergencyStopFenceEnabledEnv, "1")
	t.Setenv(runtimeTenantIDEnv, "postgres-mcp-tenant")
	t.Setenv(runtimeWorkspaceIDEnv, "postgres-mcp-workspace")
	t.Setenv("DATABASE_URL", ownerURL.String())

	// A configured but unmigrated ledger is refused without creating tables.
	dataDir := t.TempDir()
	runtime, err := openLocalMCPRuntime(dataDir, mcpReceiptTestPolicy(t, "file_read"))
	if runtime != nil {
		_ = runtime.Close()
	}
	require.ErrorContains(t, err, "schema")
	var tables int
	require.NoError(t, owner.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.tables WHERE table_schema = $1`, schema).Scan(&tables))
	require.Zero(t, tables)
	require.NoError(t, postgresmigration.Migrate(ctx, owner))
	_, err = openLocalMCPRuntime(dataDir, mcpReceiptTestPolicy(t, "file_read"))
	require.ErrorContains(t, err, "runtime role")
	for _, statement := range []string{
		`CREATE ROLE ` + role + ` LOGIN PASSWORD 'mcp-fixture' NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB`,
		`GRANT USAGE ON SCHEMA ` + schema + ` TO ` + role,
		`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA ` + schema + ` TO ` + role,
		`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA ` + schema + ` TO ` + role,
	} {
		_, err = owner.ExecContext(ctx, statement)
		require.NoError(t, err)
	}
	runtimeURL := *ownerURL
	runtimeURL.User = url.UserPassword(role, "mcp-fixture")
	t.Setenv("DATABASE_URL", runtimeURL.String())
	readerDB, err := sql.Open("postgres", runtimeURL.String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = readerDB.Close() })
	reader := store.NewPostgresReceiptStore(readerDB)
	target := filepath.Join(t.TempDir(), "readable.txt")
	require.NoError(t, os.WriteFile(target, []byte("postgres-backed-content"), 0600))
	writeTarget := filepath.Join(t.TempDir(), "must-not-exist.txt")
	var receipts []*contracts.Receipt
	for index, tool := range []string{"file_read", "file_write", "file_read"} {
		// Reopen the actual runtime for each call, retaining its anchor and chain.
		runtime, err := openLocalMCPRuntime(dataDir, mcpReceiptTestPolicy(t, "file_read"))
		require.NoError(t, err)
		arguments := map[string]any{"path": target}
		if tool == "file_write" {
			arguments = map[string]any{"path": writeTarget, "content": "must not dispatch"}
		}
		response, err := runtime.executor.Execute(withMCPTransportIdentity(ctx, "mcp-stdio", "trusted-local-credential"), mcppkg.ToolExecutionRequest{
			ToolName: tool, SessionID: "postgres-mcp-session", PrincipalID: "mcp-stdio", CredentialHash: "trusted-local-credential",
			Arguments: arguments,
		})
		require.NoError(t, err)
		require.Equal(t, tool == "file_write", response.IsError, "%+v", response)
		require.NotEmpty(t, response.ReceiptID)
		require.NoError(t, runtime.Close())
		stored, err := reader.GetCanonicalReceiptByIDForTenant(ctx, "postgres-mcp-tenant", response.ReceiptID)
		require.NoError(t, err)
		_, err = reader.GetCanonicalReceiptByIDForTenant(ctx, "foreign-tenant", response.ReceiptID)
		require.Error(t, err)
		raw, err := os.ReadFile(portableEvaluateReceiptPath(dataDir, response.ReceiptID))
		require.NoError(t, err)
		exported, err := receiptverify.ParseReceipt(raw)
		require.NoError(t, err)
		require.Equal(t, stored.Signature, exported.Signature)
		require.Equal(t, stored.PrevHash, exported.PrevHash)
		if index > 0 {
			require.NotEmpty(t, stored.PrevHash)
			require.Greater(t, stored.LamportClock, receipts[index-1].LamportClock)
		}
		receipts = append(receipts, exported)
	}
	publicKey, err := os.ReadFile(filepath.Join(dataDir, "root.pub"))
	require.NoError(t, err)
	verified := receiptverify.Verify(receipts, receiptverify.TrustRoot{Keys: map[string]string{receipts[0].KeyID: strings.TrimSpace(string(publicKey))}})
	require.True(t, verified.Valid, "%+v", verified)
	_, err = os.Stat(filepath.Join(dataDir, "helm.db"))
	require.ErrorIs(t, err, os.ErrNotExist, "Postgres mode must not create a SQLite receipt/fence database")

	// A real database failure after startup must block an otherwise allowed write.
	runtime, err = openLocalMCPRuntime(dataDir, mcpReceiptTestPolicy(t, "file_write"))
	require.NoError(t, err)
	defer runtime.Close()
	allowedTarget := filepath.Join(t.TempDir(), "allowed-write.txt")
	response, err := runtime.executor.Execute(withMCPTransportIdentity(ctx, "mcp-stdio", "trusted-local-credential"), mcppkg.ToolExecutionRequest{
		ToolName: "file_write", SessionID: "postgres-mcp-write", PrincipalID: "mcp-stdio", CredentialHash: "trusted-local-credential",
		Arguments: map[string]any{"path": allowedTarget, "content": "allowed postgres write"},
	})
	require.NoError(t, err)
	require.False(t, response.IsError, "%+v", response)
	require.NotEmpty(t, response.ReceiptID)
	contents, err := os.ReadFile(allowedTarget)
	require.NoError(t, err)
	require.Equal(t, "allowed postgres write", string(contents))
	require.NoError(t, runtime.db.Close())
	response, err = runtime.executor.Execute(withMCPTransportIdentity(ctx, "mcp-stdio", "trusted-local-credential"), mcppkg.ToolExecutionRequest{
		ToolName: "file_write", SessionID: "postgres-mcp-session", PrincipalID: "mcp-stdio", CredentialHash: "trusted-local-credential",
		Arguments: map[string]any{"path": writeTarget, "content": "must not dispatch"},
	})
	require.NoError(t, err)
	require.True(t, response.IsError)
	require.Empty(t, response.ReceiptID)
	_, err = os.Stat(writeTarget)
	require.ErrorIs(t, err, os.ErrNotExist)
}
