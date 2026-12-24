package mcpserver

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
)

func TestArtifactResultReachesTheWorkerAsItsDeclaredPayload(t *testing.T) {
	artifact, err := adapters.NewJSONResult("helm.work.delegate.result.v1", []byte(`{"child_id":"child-7"}`))
	if err != nil {
		t.Fatal(err)
	}
	observed := time.Date(2026, 10, 1, 10, 0, 0, 0, time.UTC)
	attempt := admission.Attempt{ID: "attempt-7", EffectType: "helm.work.delegate", State: "OBSERVED", Outcome: "SUCCEEDED",
		LatestObservation: &admission.Observation{Source: "workeffects.readback", TrustClass: "gateway_bound_cp", ObservedAt: observed,
			ResultRef: artifact.Digest, Artifact: artifact}}
	r := resultFor(attempt)
	if r.IsError || r.StructuredContent["status"] != "succeeded" || r.StructuredContent["result_kind"] != "artifact" ||
		r.StructuredContent["result_schema_id"] != artifact.SchemaID || r.StructuredContent["result_digest"] != artifact.Digest {
		t.Fatalf("worker result: %+v", r)
	}
	raw, err := json.Marshal(r.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Result struct {
			ChildID string `json:"child_id"`
		} `json:"result"`
		Observation struct {
			Source     string    `json:"source"`
			ResultRef  string    `json:"result_ref"`
			ObservedAt time.Time `json:"observed_at"`
		} `json:"observation"`
	}
	if json.Unmarshal(raw, &decoded) != nil || decoded.Result.ChildID != "child-7" ||
		decoded.Observation.Source != "workeffects.readback" || decoded.Observation.ResultRef != artifact.Digest || !decoded.Observation.ObservedAt.Equal(observed) {
		t.Fatalf("declared result/readback metadata did not reach the worker: %s", raw)
	}
}

// A failed effect can still have something to say: which page refused, what the
// provider holds instead. The worker reads it, and the call stays an error.
func TestAFailedEffectsResultReachesTheWorker(t *testing.T) {
	artifact, err := adapters.NewJSONResult("helm.web.read.result.v1", []byte(`{"outcome":"refused"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"OBSERVED", "RECONCILED"} {
		t.Run(state, func(t *testing.T) {
			r := resultFor(admission.Attempt{ID: "attempt-8", EffectType: "helm.web.read", State: state, Outcome: "FAILED", ReasonCode: "PRECONDITION_FAILED",
				LatestObservation: &admission.Observation{Source: "webeffects.readback", TrustClass: "public_web_unverified", ResultRef: artifact.Digest, Artifact: artifact}})
			raw, err := json.Marshal(r.StructuredContent)
			if err != nil {
				t.Fatal(err)
			}
			var got struct {
				Status     string `json:"status"`
				Outcome    string `json:"outcome"`
				ReasonCode string `json:"reason_code"`
				ResultKind string `json:"result_kind"`
				Result     struct {
					Outcome string `json:"outcome"`
				} `json:"result"`
				Observation struct {
					ResultRef string `json:"result_ref"`
				} `json:"observation"`
			}
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatal(err)
			}
			if !r.IsError || got.Status != "failed" || got.Outcome != "FAILED" || got.ReasonCode != "PRECONDITION_FAILED" {
				t.Fatalf("a failed effect must stay an error with its reason: %s", raw)
			}
			if got.ResultKind != "artifact" || got.Result.Outcome != "refused" || got.Observation.ResultRef != artifact.Digest {
				t.Fatalf("the failed effect's result did not reach the worker: %s", raw)
			}
		})
	}
}

// A failure without an observation, or one whose effect was never sent, has no
// result to show and must not pretend to have one.
func TestAFailedEffectWithoutAResultShowsNone(t *testing.T) {
	for name, observation := range map[string]*admission.Observation{
		"no observation": nil,
		"no result":      {Source: "gateway", TrustClass: "gateway"},
	} {
		t.Run(name, func(t *testing.T) {
			r := resultFor(admission.Attempt{ID: "attempt-9", State: "OBSERVED", Outcome: "FAILED", LatestObservation: observation})
			if !r.IsError || r.StructuredContent["status"] != "failed" {
				t.Fatalf("result = %+v", r)
			}
			for _, key := range []string{"result", "result_kind"} {
				if value, ok := r.StructuredContent[key]; ok {
					t.Fatalf("%s = %v, want none", key, value)
				}
			}
		})
	}
}
