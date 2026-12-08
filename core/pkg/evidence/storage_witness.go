package evidence

// quantum_posture: Storage observations are authenticated with classical Ed25519 over DSSE PAE.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"strings"
	"time"
	"unicode"

	jcs "github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
)

const storageWitnessPayloadType = "application/vnd.helm.s3-object-lock-witness.v1+json"

// StorageWitnessTrust belongs to the verifier's configuration, never the pack.
type StorageWitnessTrust struct {
	MinRetentionDays int    `json:"min_retention_days,omitempty" yaml:"min_retention_days,omitempty"`
	Endpoint         string `json:"endpoint" yaml:"endpoint"`
	PublicKey        string `json:"public_key" yaml:"public_key"`
}

// The signed v1 payload contains only these required fields. The payload type
// versions their meaning; new authoritative fields require a new type.
type storageWitnessPayload struct {
	Endpoint      string    `json:"endpoint"`
	Bucket        string    `json:"bucket"`
	Key           string    `json:"key"`
	VersionID     string    `json:"version_id"`
	ArchiveSHA256 string    `json:"archive_sha256"` // sha256:<lowercase hex>
	MerkleRoot    string    `json:"merkle_root"`    // lowercase hex, as in the pack seal
	RetentionMode string    `json:"retention_mode"`
	RetainUntil   time.Time `json:"retain_until"`
	ObservedAt    time.Time `json:"observed_at"`
}

func validWitnessOrigin(endpoint string) bool {
	u, err := url.Parse(endpoint)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && endpoint == "https://"+u.Host
}

func cleanStorageKey(key string) bool {
	return key != "" && key != "." && key != ".." && !strings.HasPrefix(key, "../") &&
		!strings.HasPrefix(key, "/") && path.Clean(key) == key && !strings.Contains(key, "\\") &&
		strings.IndexFunc(key, unicode.IsControl) < 0
}

func storageScope(uri string) (bucket, prefix string, err error) {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "s3" || u.Host == "" || u.User != nil || u.Port() != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || u.Host != u.Hostname() {
		return "", "", errors.New("storage witness requires a configured s3://bucket/prefix URI")
	}
	prefix = strings.TrimSuffix(strings.TrimPrefix(u.Path, "/"), "/")
	if prefix != "" && !cleanStorageKey(prefix) {
		return "", "", errors.New("invalid storage witness prefix")
	}
	if prefix != "" {
		prefix += "/"
	}
	return u.Host, prefix, nil
}

func (trust StorageWitnessTrust) Validate(storageURI string) error {
	if !validWitnessOrigin(trust.Endpoint) {
		return errors.New("storage witness requires a configured HTTPS origin")
	}
	key, err := hex.DecodeString(trust.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return errors.New("storage witness requires a pinned Ed25519 public key in hex")
	}
	if _, err := witnessRetentionPeriod(trust.MinRetentionDays); err != nil {
		return err
	}
	_, _, err = storageScope(storageURI)
	return err
}

func validStorageVersion(id string) bool {
	return id != "" && id != "null" && strings.TrimSpace(id) == id && strings.IndexFunc(id, unicode.IsControl) < 0
}

func witnessRetentionPeriod(days int) (time.Duration, error) {
	// Bound the integer before multiplying into a time.Duration.
	if days < 0 || days > 100000 {
		return 0, errors.New("minimum witness retention must be between 1 and 100000 days")
	}
	if days == 0 {
		days = 1
	}
	return time.Duration(days) * 24 * time.Hour, nil
}

func (proof storageWitnessPayload) checkRetention(now time.Time, days int) error {
	minimum, err := witnessRetentionPeriod(days)
	if err != nil {
		return err
	}
	switch {
	case proof.RetentionMode != "COMPLIANCE":
		return errors.New("storage witness requires COMPLIANCE Object Lock")
	case proof.ObservedAt.IsZero() || proof.ObservedAt.After(now):
		return errors.New("storage witness observation time is missing or in the future")
	case !proof.RetainUntil.After(now):
		return errors.New("storage witness retention has expired")
	case proof.RetainUntil.Sub(proof.ObservedAt) < minimum:
		return fmt.Errorf("storage witness observed less than the required %v retention", minimum)
	}
	return nil
}

// decodeClosedWitnessJSON accepts ordinary JSON formatting but refuses repeated,
// missing, extra or case-folded names. Neither the DSSE verifier nor the signer
// canonicalizes payload bytes for the signature.
func decodeClosedWitnessJSON(data []byte, target any) error {
	original, err := jcs.Transform(data)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, target); err != nil {
		return err
	}
	encoded, err := json.Marshal(target)
	if err != nil {
		return err
	}
	typed, err := jcs.Transform(encoded)
	if err != nil {
		return err
	}
	if !bytes.Equal(original, typed) {
		return errors.New("JSON does not match the closed storage witness schema")
	}
	return nil
}

func readStorageProof(filePath string) ([]byte, error) {
	const maxProofBytes = 64 << 10
	info, err := os.Stat(filePath)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxProofBytes {
		return nil, errors.New("expected a regular storage proof file of at most 64 KiB")
	}
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxProofBytes+1))
	if len(data) > maxProofBytes {
		return nil, errors.New("storage proof exceeds 64 KiB")
	}
	return data, err
}

func verifyStorageWitness(data []byte, seal EvidencePackSeal, cfg *EvidencePackTrustConfig, archive string, now time.Time) (string, error) {
	var envelope dsse.Envelope
	if err := decodeClosedWitnessJSON(data, &envelope); err != nil {
		return "invalid", fmt.Errorf("parse storage witness: %w", err)
	}
	if envelope.PayloadType != storageWitnessPayloadType || len(envelope.Signatures) != 1 {
		return "invalid", errors.New("unsupported storage witness payload type or signature count")
	}
	if cfg == nil || cfg.StorageWitness == nil {
		return externalProofUnverifiable, errors.New("storage witness key and provider are not configured")
	}
	trust := cfg.StorageWitness
	if err := trust.Validate(cfg.Storage.URI); err != nil {
		return externalProofUnverifiable, err
	}
	if cfg.Storage.Type != "s3" && cfg.Storage.Type != "s3-object-lock" {
		return "invalid", errors.New("storage witness requires configured S3 storage")
	}
	pub, _ := hex.DecodeString(trust.PublicKey)
	if strings.EqualFold(trust.PublicKey, cfg.TrustedKeys[seal.Signer.KeyID]) || strings.EqualFold(trust.PublicKey, cfg.Signer.PublicKey) || strings.EqualFold(trust.PublicKey, seal.Signer.PublicKey) {
		return "invalid", errors.New("storage witness key must be independent of the pack signer")
	}
	signature := envelope.Signatures[0]
	payload, err := envelope.DecodeB64Payload()
	if err != nil {
		return "invalid", fmt.Errorf("decode storage witness payload: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(signature.Sig)
	if err != nil || signature.KeyID != sha256HashString(pub) || !ed25519.Verify(pub, dsse.PAE(envelope.PayloadType, payload), sig) {
		return "invalid", errors.New("storage witness signature does not match the configured witness")
	}
	var proof storageWitnessPayload
	if err := decodeClosedWitnessJSON(payload, &proof); err != nil {
		return "invalid", fmt.Errorf("parse signed storage witness payload: %w", err)
	}
	bucket, prefix, _ := storageScope(cfg.Storage.URI)
	if proof.Endpoint != trust.Endpoint || proof.Bucket != bucket || !cleanStorageKey(proof.Key) || !strings.HasPrefix(proof.Key, prefix) || !validStorageVersion(proof.VersionID) {
		return "invalid", errors.New("storage witness object does not match the configured provider, bucket, prefix or required version")
	}
	for _, storage := range []EvidencePackSealStorage{cfg.Storage, seal.Storage} {
		if storage.Bucket != "" && storage.Bucket != proof.Bucket || storage.Key != "" && storage.Key != proof.Key || storage.Endpoint != "" && storage.Endpoint != proof.Endpoint {
			return "invalid", errors.New("storage witness object does not match storage metadata")
		}
		if storage.Prefix != "" && !strings.HasPrefix(proof.Key, strings.TrimSuffix(storage.Prefix, "/")+"/") {
			return "invalid", errors.New("storage witness object does not match storage prefix")
		}
	}
	if seal.Storage.URI != "" {
		bucket, prefix, err := storageScope(seal.Storage.URI)
		if err != nil || bucket != proof.Bucket || !strings.HasPrefix(proof.Key, prefix) {
			return "invalid", errors.New("storage witness object does not match seal storage URI")
		}
	}
	if err := proof.checkRetention(now, trust.MinRetentionDays); err != nil {
		return "invalid", err
	}
	if proof.MerkleRoot != seal.MerkleRoot || len(proof.MerkleRoot) != 64 || !validSHA256ReceiptHash(proof.MerkleRoot) {
		return "invalid", errors.New("storage witness merkle_root mismatch")
	}
	if archive == "" {
		return externalProofUnverifiable, errors.New("storage witness requires the exact archived EvidencePack bytes")
	}
	actual, err := HashFile(archive)
	if err != nil {
		return "invalid", fmt.Errorf("hash storage archive: %w", err)
	}
	if actual != proof.ArchiveSHA256 {
		return "invalid", errors.New("storage witness archive_sha256 mismatch")
	}
	return "verified", nil
}
