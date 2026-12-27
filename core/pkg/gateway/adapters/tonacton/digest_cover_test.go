package tonacton

// What an approval of a TON Acton operation holds, against what the operation
// sends to the chain.
//
// quantum_posture: SHA-256 argument digests only.

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/connectors/ton/acton"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

// A limit of the claim: publishing a library is high-risk and waits for the
// owner, who signs library_path and not what is in the file. Whoever can write
// the tenant's workspace changes the file after the approval, and the approved
// digest still sends it. A digest of the file among the arguments, compared
// before Acton starts, would close it; then turn this test around.
func TestAnApprovedPathStillSendsAFileThatChanged(t *testing.T) {
	r := newRig(t, true)
	r.project("demo")
	effect, digest := effectOf(t, acton.ActionLibraryPublishTN, "demo", scriptArgs())
	if risk := declarationOf(t, r.a, effect.EffectType).RiskClass; risk != adapters.RiskHigh {
		t.Fatalf("%s is %s: no owner is asked, and this test is about an owner's signature", effect.EffectType, risk)
	}
	library := filepath.Join(r.workspace, "t1", "demo", "libs", "lib.boc")
	if err := os.MkdirAll(filepath.Dir(library), 0o750); err != nil {
		t.Fatal(err)
	}
	for attempt, content := range map[string]string{"att-shown": "the library the owner was shown", "att-changed": "another library"} {
		if err := os.WriteFile(library, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		effect.Invocation.AttemptID = attempt
		if got := r.a.Dispatch(context.Background(), creds{secret: testSecret}, effect, digest); got.Status != adapters.DispatchSent {
			t.Errorf("%q under one approved digest: %+v", content, got)
		}
	}
}
