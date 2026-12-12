package pdp

import (
	"errors"
	"fmt"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
)

// ErrPDPHashFailure marks infrastructure failures while binding a policy
// response to its deterministic receipt hash. Callers must fail closed when
// this error is returned, even when a deny response is also present.
var ErrPDPHashFailure = errors.New("pdp: decision hash failure")

var computeDecisionHash = ComputeDecisionHash

func attachDecisionHash(resp *DecisionResponse) error {
	hash, err := computeDecisionHash(resp)
	if err != nil {
		if errors.Is(err, ErrPDPHashFailure) {
			return err
		}
		return fmt.Errorf("%w: %v", ErrPDPHashFailure, err)
	}
	resp.DecisionHash = hash
	return nil
}

func denyForHashFailure(policyRef string, err error) (*DecisionResponse, error) {
	if err == nil {
		err = ErrPDPHashFailure
	} else if !errors.Is(err, ErrPDPHashFailure) {
		err = fmt.Errorf("%w: %v", ErrPDPHashFailure, err)
	}
	return &DecisionResponse{
		Allow:      false,
		ReasonCode: string(contracts.ReasonPDPError),
		PolicyRef:  policyRef,
	}, err
}
