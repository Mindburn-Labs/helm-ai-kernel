package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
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

func aggregateFixture(t *testing.T, source string) (*Adapter, *memProvider, adapters.Effect, string) {
	t.Helper()
	mem := newMem()
	a, err := New([]Backend{{Name: "docker", ValidateRuntime: testValidate, Open: func(ctx context.Context, _ string) (actuators.Provider, context.Context, error) {
		return mem, ctx, nil
	}}})
	require.NoError(t, err)
	id := "helm-sbx-0123456789abcdef"
	mem.adopt(id, map[string]string{actuators.LabelTenant: tenantLabel(tenantA), actuators.LabelAttempt: "create-attempt"})
	mem.sandboxes[id].Runtime = aggregateImage
	args, err := json.Marshal(aggregateArgs{Schema: aggregateSchemaID, Source: source})
	require.NoError(t, err)
	// The fake Docker exec runs the shipped scripts in this test's own directory.
	dir := filepath.Join(t.TempDir(), "files")
	mem.execResult = func(argv []string) (*actuators.ExecResult, bool) {
		for i, arg := range argv {
			if arg == aggregateDir {
				argv[i] = dir
			}
		}
		return nil, false
	}
	return a, mem, effectFor(EffectAggregateTSV, "sandbox/docker/"+id, string(args), tenantA, attemptID(t)), dir
}

// loseAggregateAck lets the command finish, then simulates a dropped response.
type loseAggregateAck struct {
	*memProvider
	lost bool
}

func (p *loseAggregateAck) Exec(ctx context.Context, id string, req *actuators.ExecRequest) (*actuators.ExecResult, error) {
	result, err := p.memProvider.Exec(ctx, id, req)
	if err == nil && !p.lost && len(req.Command) >= 4 && req.Command[3] == "helm-exec" {
		p.lost = true
		return nil, errors.New("connection closed after writing the aggregation")
	}
	return result, err
}

func TestAggregateTSVReadsTheFilesAndReconcilesWithoutRewriting(t *testing.T) {
	// Numeric-looking keys, shell metacharacters, duplicate Unicode keys,
	// negative values and zero all have independent byte-for-byte expectations.
	const source = "item\tunits\ntools\t3\ncafé\t4\n01\t-3\n1\t1\ntools\t-1\ncafé\t-4\n$(false)\t8\n"
	const totals = "item\trows\tunits\n$(false)\t1\t8\n01\t1\t-3\n1\t1\t1\ncafé\t2\t0\ntools\t2\t2\n"
	a, mem, e, dir := aggregateFixture(t, source)
	p := &loseAggregateAck{memProvider: mem}
	backend := a.backends["docker"]
	backend.Open = func(ctx context.Context, _ string) (actuators.Provider, context.Context, error) { return p, ctx, nil }
	a.backends["docker"] = backend
	decl, ok := a.declaration(EffectAggregateTSV)
	require.True(t, ok)
	require.Equal(t, adapters.RiskMedium, decl.RiskClass)
	shell, _ := a.declaration(EffectExec)
	require.Equal(t, adapters.RiskHigh, shell.RiskClass)
	_, err := a.Prepare(t.Context(), nil, e)
	require.NoError(t, err)
	require.NoDirExists(t, dir)
	d := a.Dispatch(t.Context(), nil, e, digest(string(e.Arguments)))
	require.Equal(t, adapters.DispatchIndefinite, d.Status, d.Detail)
	expected := map[string]string{"source.tsv": source, "totals.tsv": totals}
	for name, want := range expected {
		body, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		require.Equal(t, want, string(body))
	}
	schema, err := adapters.CompileResultSchema(decl)
	require.NoError(t, err)
	observe := func(want adapters.Outcome) map[string]any {
		o := a.Observe(t.Context(), nil, e)
		require.Equal(t, want, o.Outcome, o.Detail)
		require.Equal(t, trustSandbox, o.Observation.TrustClass)
		require.NoError(t, schema.Validate(o.Observation.Artifact))
		return artifactOf(t, o.Observation)
	}
	result := observe(adapters.OutcomeSucceeded)
	require.Equal(t, fmt.Sprintf("%x", sha256.Sum256([]byte(source))), result["source_sha256"])
	require.Equal(t, fmt.Sprintf("%x", sha256.Sum256([]byte(totals))), result["output_sha256"])
	require.Equal(t, "completed", result["state"])
	// Retrying the same permit may observe the files, never silently repair them.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "totals.tsv"), []byte(totals+"x"), 0600))
	require.Equal(t, adapters.DispatchSent, a.Dispatch(t.Context(), nil, e, digest(string(e.Arguments))).Status)
	failed := observe(adapters.OutcomeFailed)
	require.Equal(t, "failed", failed["state"])
	require.NotContains(t, failed, "output_sha256")
	require.NoError(t, os.Remove(filepath.Join(recordDir(e.Invocation.AttemptID), "rc")))
	require.Equal(t, adapters.OutcomeUnknown, a.Observe(t.Context(), nil, e).Outcome)
}

func TestAggregateTSVRefusesUnscopedOrExecutableInputs(t *testing.T) {
	a, mem, e, dir := aggregateFixture(t, "item\tunits\na\t1\n")
	schema, err := adapters.CompileArgumentSchema(aggregateDeclaration())
	require.NoError(t, err)
	require.NoError(t, schema.Validate(e.Arguments))
	valid := string(e.Arguments)
	probe := func(effect adapters.Effect, permit []byte) {
		d := a.Dispatch(t.Context(), nil, effect, permit)
		require.Equal(t, adapters.DispatchNotSent, d.Status, d.Detail)
		require.Zero(t, mem.execCalls)
	}
	for _, spec := range []string{
		strings.Replace(valid, `"source_tsv"`, `"SOURCE_TSV"`, 1),
		strings.Replace(valid, `"schema"`, `"command":["echo"],"schema"`, 1),
		strings.Replace(valid, `"schema"`, `"workdir":"/tmp","schema"`, 1),
		strings.Replace(valid, `"schema"`, `"source_tsv":"x","schema"`, 1),
		strings.Replace(valid, `a\t1\n`, `a\t1.5\n`, 1),
		strings.Replace(valid, `a\t1\n`, strings.Repeat(`a\t1\n`, 1400), 1),
	} {
		require.Error(t, schema.Validate([]byte(spec)))
		invalid := e
		invalid.Arguments = []byte(spec)
		probe(invalid, digest(spec))
	}
	permit := digest(valid)
	probe(e, digest("different"))
	noScope := e
	noScope.Invocation = nil
	probe(noScope, permit)
	cloud := e
	cloud.Target = strings.Replace(e.Target, "/docker/", "/e2b/", 1)
	probe(cloud, permit)
	c := newTestAdapter(t, newMem())
	_, ok := c.declaration(EffectAggregateTSV)
	require.False(t, ok)
	id := "helm-sbx-0123456789abcdef"
	for _, mutation := range []func(*actuators.Info){
		func(i *actuators.Info) { i.Runtime = "alpine:latest" },
		func(i *actuators.Info) {
			i.Runtime = aggregateImage
			i.Labels[actuators.LabelTenant] = tenantLabel(tenantB)
		},
	} {
		mutation(mem.sandboxes[id])
		_, err := a.Prepare(t.Context(), nil, e)
		require.Error(t, err)
		probe(e, permit)
		require.Equal(t, adapters.OutcomeUnknown, a.Observe(t.Context(), nil, e).Outcome)
	}
	require.NoDirExists(t, dir)
}

func TestAggregateTSVRefusesAnExistingOutputDirectory(t *testing.T) {
	a, _, e, dir := aggregateFixture(t, "item\tunits\na\t1\n")
	other := t.TempDir()
	require.NoError(t, os.Symlink(other, dir))
	d := a.Dispatch(t.Context(), nil, e, digest(string(e.Arguments)))
	require.Equal(t, adapters.DispatchSent, d.Status)
	o := a.Observe(t.Context(), nil, e)
	require.Equal(t, adapters.OutcomeFailed, o.Outcome)
	require.Equal(t, contracts.ReasonReadbackMismatch, o.Reason)
	entries, err := os.ReadDir(other)
	require.NoError(t, err)
	require.Empty(t, entries)
}
