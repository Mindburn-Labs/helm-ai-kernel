package sandbox

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

// givesOnce is the gateway's token source when a stop answers right after the
// provider was opened.
type givesOnce struct{ asked int }

func (g *givesOnce) Token(context.Context) (string, error) {
	if g.asked++; g.asked > 1 {
		return "", adapters.Refuse(contracts.ReasonEmergencyStopFenced, "stopped")
	}
	return testKey, nil
}

func TestAStopAfterTheProviderIsOpenedHoldsBackEveryWrite(t *testing.T) {
	mem := newMem()
	ta := newTestAdapter(t, mem)
	id := createSandbox(t, ta, tenantA)
	created, ran := mem.createCalls, len(mem.argv)
	for _, c := range []struct{ effectType, target, args string }{
		{EffectCreate, "sandbox/e2b", createArgsJSON},
		{EffectExec, "sandbox/e2b/" + id, execArgsJSON(60, "", "echo", "hello")},
		{EffectTerminate, "sandbox/e2b/" + id, `{"schema":"helm.sandbox.terminate.v1"}`},
	} {
		t.Run(c.effectType, func(t *testing.T) {
			d := ta.Dispatch(t.Context(), &givesOnce{}, effectFor(c.effectType, c.target, c.args, tenantA, attemptID(t)), digest(c.args))
			assert.Equal(t, adapters.DispatchNotSent, d.Status)
			assert.Equal(t, contracts.ReasonEmergencyStopFenced, d.Reason)
		})
	}
	assert.Equal(t, created, mem.createCalls)
	assert.Len(t, mem.argv, ran)
	info, err := mem.Lookup(t.Context(), id)
	require.NoError(t, err)
	assert.Equal(t, "running", string(info.Status))
}
