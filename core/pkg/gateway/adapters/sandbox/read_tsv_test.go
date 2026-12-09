package sandbox

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts/actuators"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

func TestReadTSVReturnsTheSandboxBytes(t *testing.T) {
	a, mem, aggregate, _ := aggregateFixture(t, "item\tunits\na\t1\n")
	read := effectFor(EffectReadTSV, aggregate.Target, `{"schema":"helm.sandbox.read_tsv.v1"}`, tenantA, attemptID(t))
	decl, ok := a.declaration(EffectReadTSV)
	require.True(t, ok)
	require.True(t, decl.RequiresDisclosurePolicy)
	require.False(t, decl.Writes())
	require.Equal(t, adapters.RiskLow, decl.RiskClass)
	decl, _ = a.declaration(EffectExec)
	require.Equal(t, adapters.RiskHigh, decl.RiskClass)
	const observed = "item\trows\tunits\ncafé\t2\t-8\n"
	providerResult := &actuators.ExecResult{Stdout: []byte(observed)}
	mem.execResult = func(argv []string) (*actuators.ExecResult, bool) {
		require.Equal(t, []string{"sh", "-c", readTotals, "read-tsv", aggregateDir, "totals.tsv", "16385"}, argv)
		return providerResult, true
	}

	_, err := a.Prepare(t.Context(), nil, read)
	require.NoError(t, err)
	require.Zero(t, mem.execCalls)
	dispatch := func() adapters.DispatchResult {
		return a.Dispatch(t.Context(), nil, read, digest(string(read.Arguments)))
	}
	require.Equal(t, adapters.DispatchSent, dispatch().Status)
	result := a.Observe(t.Context(), nil, read)
	require.Equal(t, adapters.OutcomeSucceeded, result.Outcome, result.Detail)
	require.Equal(t, trustSandbox, result.Observation.TrustClass)
	schema, err := adapters.CompileResultSchema(readTSVDeclaration())
	require.NoError(t, err)
	require.NoError(t, schema.Validate(result.Observation.Artifact))
	v := artifactOf(t, result.Observation)
	require.Equal(t, observed, v["content_tsv"])
	require.Equal(t, fmt.Sprintf("%x", sha256.Sum256([]byte(observed))), v["content_sha256"])
	require.Equal(t, "docker", v["provider"])
	require.Equal(t, strings.TrimPrefix(aggregate.Target, "sandbox/docker/"), v["sandbox_id"])

	for _, invalid := range []struct {
		name   string
		result actuators.ExecResult
		reason contracts.ReasonCode
	}{
		{"oversize", actuators.ExecResult{Stdout: bytes.Repeat([]byte{'a'}, maxTotalsBytes+1)}, contracts.ReasonProviderResponseTooLarge},
		{"provider truncation", actuators.ExecResult{Stdout: []byte(observed), StdoutTruncated: true}, contracts.ReasonProviderResponseTooLarge},
		{"interrupted", actuators.ExecResult{Stdout: []byte(observed), OOMKilled: true}, contracts.ReasonProviderError},
		{"missing file", actuators.ExecResult{ExitCode: 1}, contracts.ReasonProviderError},
		{"incomplete row", actuators.ExecResult{Stdout: []byte(strings.TrimSuffix(observed, "\n"))}, contracts.ReasonConnectorContractDrift},
		{"invalid encoding", actuators.ExecResult{Stdout: bytes.ReplaceAll([]byte(observed), []byte("café"), []byte{0xff})}, contracts.ReasonConnectorContractDrift},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			providerResult = &invalid.result
			d := dispatch()
			require.Equal(t, adapters.DispatchNotSent, d.Status)
			require.Equal(t, invalid.reason, d.Reason)
			o := a.Observe(t.Context(), nil, read)
			require.Equal(t, adapters.OutcomeUnknown, o.Outcome)
			require.Nil(t, o.Observation)
		})
	}
}

func TestReadTSVRefusesOutOfScopeInputsAndSymlinks(t *testing.T) {
	a, mem, aggregate, dir := aggregateFixture(t, "item\tunits\na\t1\n")
	read := effectFor(EffectReadTSV, aggregate.Target, `{"schema":"helm.sandbox.read_tsv.v1"}`, tenantA, attemptID(t))
	schema, err := adapters.CompileArgumentSchema(readTSVDeclaration())
	require.NoError(t, err)
	require.NoError(t, schema.Validate(read.Arguments))
	for _, invalid := range []string{
		`{"schema":"helm.sandbox.read_tsv.v1","path":"other.tsv"}`,
		`{"schema":"helm.sandbox.read_tsv.v1","command":["cat"]}`,
		`{"schema":"helm.sandbox.read_tsv.v1","schema":"helm.sandbox.read_tsv.v1"}`,
		`{"Schema":"helm.sandbox.read_tsv.v1"}`,
	} {
		require.Error(t, schema.Validate([]byte(invalid)))
		e := read
		e.Arguments = []byte(invalid)
		_, err := a.Prepare(t.Context(), nil, e)
		require.Error(t, err)
		require.Equal(t, adapters.DispatchNotSent, a.Dispatch(t.Context(), nil, e, digest(invalid)).Status)
	}
	digestRead := digest(string(read.Arguments))
	require.Equal(t, adapters.DispatchNotSent, a.Dispatch(t.Context(), nil, read, digest("other arguments")).Status)
	other := effectFor(EffectReadTSV, aggregate.Target, string(read.Arguments), tenantB, attemptID(t))
	require.Equal(t, adapters.DispatchNotSent, a.Dispatch(t.Context(), nil, other, digestRead).Status)
	id := strings.TrimPrefix(aggregate.Target, "sandbox/docker/")
	mem.sandboxes[id].Runtime = "alpine:latest"
	require.Equal(t, adapters.OutcomeUnknown, a.Observe(t.Context(), nil, read).Outcome)
	mem.sandboxes[id].Runtime = aggregateImage
	require.Zero(t, mem.execCalls)
	require.NoError(t, os.Mkdir(dir, 0700))
	outside := filepath.Join(t.TempDir(), "other.tsv")
	require.NoError(t, os.WriteFile(outside, []byte("item\trows\tunits\nprivate\t1\t1\n"), 0600))
	require.NoError(t, os.Symlink(outside, filepath.Join(dir, "totals.tsv")))
	o := a.Observe(t.Context(), nil, read)
	require.Equal(t, adapters.OutcomeUnknown, o.Outcome)
	require.Nil(t, o.Observation)
}
