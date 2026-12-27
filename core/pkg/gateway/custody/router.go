package custody

import (
	"context"
	"fmt"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

// Source is one family's connection custody: admission.Credentials, which this
// package cannot import.
type Source interface {
	Token(ctx context.Context, tenantID string, effect adapters.Effect) (string, error)
}

// Router hands an effect to the custody of its family, the first segment of its
// effect type: "github", "sandbox", "ton". A family with no entry has no
// credentials.
type Router map[string]Source

// Token implements admission.Credentials.
func (r Router) Token(ctx context.Context, tenantID string, effect adapters.Effect) (string, error) {
	family, _, _ := strings.Cut(effect.EffectType, ".")
	source, ok := r[family]
	if !ok {
		return "", fmt.Errorf("custody: the gateway has no credentials for %s effects", family)
	}
	return source.Token(ctx, tenantID, effect)
}
