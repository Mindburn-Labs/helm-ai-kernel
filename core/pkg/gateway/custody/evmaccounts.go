package custody

// quantum_posture: derives classical secp256k1 account keys from one secret with
// HMAC-SHA256; no post-quantum claim is made.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet/evm"
)

// EVMAccounts holds the gateway's accounts on one chain: one for each tenant,
// all from one secret of 32 bytes in hexadecimal. Such an account is what an
// owner names as the agent of their wallet contract. It owns nothing: it pays the
// owner's list up to the owner's total, and the owner's account ends that.
//
// The file is read on every call and its key is kept nowhere. Changing the secret
// changes every account, so each owner has to open a session for the new one.
type EVMAccounts struct {
	File    string
	ChainID uint64
}

// Token implements Source: the tenant's account key in hexadecimal.
func (a EVMAccounts) Token(_ context.Context, tenantID string, _ adapters.Effect) (string, error) {
	key, err := a.key(tenantID)
	if err != nil {
		return "", err
	}
	return key.Hex(), nil
}

// Address is the tenant's account, which is no secret.
func (a EVMAccounts) Address(tenantID string) (evm.Address, error) {
	key, err := a.key(tenantID)
	if err != nil {
		return evm.Address{}, err
	}
	return key.Address(), nil
}

func (a EVMAccounts) key(tenantID string) (*evm.Key, error) {
	if tenantID == "" {
		return nil, errors.New("custody: an account belongs to a tenant")
	}
	f, err := os.Open(a.File) // #nosec G304 -- operator-configured secret mount path
	if err != nil {
		return nil, errors.New("custody: the wallet accounts' secret is not readable")
	}
	defer func() { _ = f.Close() }()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("custody: the wallet accounts' secret must be a regular file readable by its owner only")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 256))
	if err != nil {
		return nil, errors.New("custody: the wallet accounts' secret is not readable")
	}
	secret, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(secret) != sha256.Size || [sha256.Size]byte(secret) == [sha256.Size]byte{} {
		return nil, errors.New("custody: the wallet accounts' secret is not 32 bytes in hexadecimal")
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = fmt.Fprintf(mac, "helm/evm-agent-key/v1\x00%d\x00%s", a.ChainID, tenantID)
	return evm.NewKey(mac.Sum(nil))
}
