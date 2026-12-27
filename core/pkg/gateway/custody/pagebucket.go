package custody

// quantum_posture: reads an opaque access key id and secret from a mounted
// file; nothing here signs or verifies, and no post-quantum claim is made.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

// PageBucket is the credential of the two buckets the page edge reads. It is the
// gateway's own: no tenant has or needs one. The file holds
// "<access key id>:<secret>" and is read on every call, so a changed key needs
// no restart.
type PageBucket struct{ File string }

// Token implements Source.
func (p PageBucket) Token(context.Context, string, adapters.Effect) (string, error) {
	raw, err := os.ReadFile(p.File) // #nosec G304 -- operator-configured secret mount path
	if err != nil {
		return "", fmt.Errorf("custody: the page bucket's credential: %w", err)
	}
	id, secret, ok := strings.Cut(strings.TrimSpace(string(raw)), ":")
	if !ok || id == "" || secret == "" || strings.ContainsAny(id+secret, " \t\r\n:") {
		return "", errors.New("custody: the page bucket's credential is not <access key id>:<secret>")
	}
	return id + ":" + secret, nil
}
