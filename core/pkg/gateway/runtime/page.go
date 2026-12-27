package runtime

// quantum_posture: loads a classical Ed25519 seed and public keys for the page
// records; no post-quantum key is loaded and no such claim is made.

import (
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"fmt"
	"log/slog"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/page"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/custody"
)

const (
	envPagesEndpoint       = "HELM_GATEWAY_PAGES_ENDPOINT"
	envPagesBucket         = "HELM_GATEWAY_PAGES_BUCKET"
	envPagesRecordsBucket  = "HELM_GATEWAY_PAGES_RECORDS_BUCKET"
	envPagesDomain         = "HELM_GATEWAY_PAGES_DOMAIN"
	envPagesCredentialFile = "HELM_GATEWAY_PAGES_CREDENTIAL_FILE" //nolint:gosec // G101: the name of a setting
	envPagesSigningKeyFile = "HELM_GATEWAY_PAGES_SIGNING_KEY_FILE"
	// envPagesPublicKeys is the same value as the page edge's PAGE_KEYS: raw
	// Ed25519 public keys in base64, separated by commas while one replaces
	// another.
	envPagesPublicKeys = "HELM_GATEWAY_PAGES_PUBLIC_KEYS"
)

// pagesFromEnv adds the page effects when the operator set all of their
// settings. Some of them alone are an error, so a gateway never seems to
// publish and cannot.
func pagesFromEnv(getenv func(string) string, db *sql.DB, c *admission.Config) error {
	names := []string{envPagesEndpoint, envPagesBucket, envPagesRecordsBucket, envPagesDomain, envPagesCredentialFile, envPagesSigningKeyFile, envPagesPublicKeys}
	set := map[string]string{}
	for _, name := range names {
		if value := strings.TrimSpace(getenv(name)); value != "" {
			set[name] = value
		}
	}
	switch len(set) {
	case 0:
		slog.Info("no page bucket is configured; the page and host effect types are off", "set", envPagesBucket)
		return nil
	case len(names):
	default:
		return fmt.Errorf("set all of %s, or none", strings.Join(names, ", "))
	}
	seed, err := readSeed(envPagesSigningKeyFile, set[envPagesSigningKeyFile])
	if err != nil {
		return err
	}
	var trusted []ed25519.PublicKey
	for text := range strings.SplitSeq(set[envPagesPublicKeys], ",") {
		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
		if err != nil || len(key) != ed25519.PublicKeySize {
			return fmt.Errorf("%s must hold raw Ed25519 public keys in base64, separated by commas", envPagesPublicKeys)
		}
		trusted = append(trusted, key)
	}
	keys, err := page.NewKeys(seed, trusted)
	if err != nil {
		return fmt.Errorf("%s and %s: %w", envPagesSigningKeyFile, envPagesPublicKeys, err)
	}
	adapter, err := page.New(page.Config{DB: db, Keys: keys, Endpoint: set[envPagesEndpoint],
		Releases: set[envPagesBucket], Records: set[envPagesRecordsBucket], Domain: set[envPagesDomain]})
	if err != nil {
		return err
	}
	c.Adapters = append(c.Adapters, adapter)
	router, ok := c.Credentials.(custody.Router)
	if !ok {
		router = custody.Router{}
		c.Credentials = router
	}
	bucket := custody.PageBucket{File: set[envPagesCredentialFile]}
	router["page"], router["domain"] = bucket, bucket
	return nil
}
