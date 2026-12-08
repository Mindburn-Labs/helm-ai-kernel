package evidence

// quantum_posture: Storage verification binds SHA-256 archive bytes and the
// classical Ed25519 key authenticated by the EvidencePack seal.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/verifier/packfs"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
)

const (
	EvidencePackStorageReceiptSchemaS3       = "helm.evidence.storage.s3-object-lock.v1"
	legacyEvidencePackStorageReceiptSchemaS3 = "helm.evidencepack.storage.s3-object-lock.v1"
)

// EvidencePackStorageReceipt represents either unsigned legacy metadata or a
// DSSE witness. Reading an envelope does not authenticate it.
type EvidencePackStorageReceipt struct {
	Witness *dsse.Envelope `json:"-"`

	SchemaVersion string    `json:"schema_version"`
	StorageType   string    `json:"storage_type"`
	SubjectRoot   string    `json:"subject_root"`
	Bucket        string    `json:"bucket"`
	Key           string    `json:"key"`
	Region        string    `json:"region,omitempty"`
	VersionID     string    `json:"version_id"`
	ETag          string    `json:"etag,omitempty"`
	ObjectHash    string    `json:"object_hash"`
	RetentionMode string    `json:"retention_mode"`
	RetainUntil   time.Time `json:"retain_until"`
	StoredAt      time.Time `json:"stored_at"`
}

type legacyStorageReceiptJSON EvidencePackStorageReceipt

func (r EvidencePackStorageReceipt) MarshalJSON() ([]byte, error) {
	if r.Witness != nil {
		return json.Marshal(r.Witness)
	}
	return json.Marshal(legacyStorageReceiptJSON(r))
}

func (r *EvidencePackStorageReceipt) UnmarshalJSON(data []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	if fields["payloadType"] != nil || fields["signatures"] != nil || fields["payload"] != nil {
		var envelope dsse.Envelope
		if err := decodeClosedWitnessJSON(data, &envelope); err != nil {
			return fmt.Errorf("parse storage witness: %w", err)
		}
		*r = EvidencePackStorageReceipt{Witness: &envelope}
		return nil
	}
	var legacy legacyStorageReceiptJSON
	if err := json.Unmarshal(data, &legacy); err != nil {
		return err
	}
	*r = EvidencePackStorageReceipt(legacy)
	return nil
}

var loadS3ObjectLockConfig = config.LoadDefaultConfig

func DefaultStorageReceiptPath(bundlePath string) string {
	return bundlePath + ".storage.json"
}

func WriteStorageReceipt(path string, receipt EvidencePackStorageReceipt) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("storage receipt path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

func ReadStorageReceipt(path string) (*EvidencePackStorageReceipt, error) {
	data, err := packfs.ReadPathLimit(path, 64<<10)
	if err != nil {
		return nil, err
	}
	var receipt EvidencePackStorageReceipt
	if err := json.Unmarshal(data, &receipt); err != nil {
		return nil, err
	}
	return &receipt, nil
}

func StoreArchiveWithS3ObjectLock(ctx context.Context, archivePath, subjectRoot string, cfg EvidencePackSealStorage) (*EvidencePackStorageReceipt, error) {
	if strings.TrimSpace(cfg.Bucket) == "" {
		return nil, fmt.Errorf("S3 storage bucket is required")
	}
	region := firstNonEmpty(cfg.Region, os.Getenv("ARTIFACT_S3_REGION"), os.Getenv("AWS_REGION"), "us-east-1")
	retainUntil := cfg.RetainUntil
	if retainUntil.IsZero() {
		days := cfg.RetentionDays
		if days <= 0 {
			days = 365
		}
		retainUntil = time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour)
	}
	mode := strings.ToUpper(firstNonEmpty(cfg.ObjectLockMode, "COMPLIANCE"))
	if mode != "COMPLIANCE" {
		return nil, fmt.Errorf("customer storage requires COMPLIANCE Object Lock mode, got %s", mode)
	}
	data, err := os.ReadFile(archivePath)
	if err != nil {
		return nil, err
	}
	objectHash := sha256HashString(data)
	key := strings.TrimLeft(cfg.Prefix, "/")
	if key != "" && !strings.HasSuffix(key, "/") {
		key += "/"
	}
	key += strings.TrimSuffix(strings.TrimPrefix(objectHash, "sha256:"), ".tar") + ".tar"

	awsCfg, err := loadS3ObjectLockConfig(ctx, config.WithRegion(region))
	if err != nil {
		return nil, fmt.Errorf("load AWS config: %w", err)
	}
	client := s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		if cfg.Endpoint != "" {
			o.BaseEndpoint = aws.String(cfg.Endpoint)
			o.UsePathStyle = true
		}
	})
	put, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:                    aws.String(cfg.Bucket),
		Key:                       aws.String(key),
		Body:                      bytes.NewReader(data),
		ContentType:               aws.String("application/x-tar"),
		ObjectLockMode:            s3types.ObjectLockModeCompliance,
		ObjectLockRetainUntilDate: aws.Time(retainUntil),
	})
	if err != nil {
		return nil, fmt.Errorf("s3 object-lock put failed: %w", err)
	}
	versionID := ""
	if put.VersionId != nil {
		versionID = *put.VersionId
	}
	if strings.TrimSpace(versionID) == "" {
		return nil, fmt.Errorf("s3 object-lock put did not return a version id")
	}
	etag := ""
	if put.ETag != nil {
		etag = strings.Trim(*put.ETag, `"`)
	}
	return &EvidencePackStorageReceipt{
		SchemaVersion: EvidencePackStorageReceiptSchemaS3,
		StorageType:   "s3-object-lock",
		SubjectRoot:   subjectRoot,
		Bucket:        cfg.Bucket,
		Key:           key,
		Region:        region,
		VersionID:     versionID,
		ETag:          etag,
		ObjectHash:    objectHash,
		RetentionMode: mode,
		RetainUntil:   retainUntil.UTC(),
		StoredAt:      time.Now().UTC(),
	}, nil
}

func VerifyStorageReceiptForSeal(seal EvidencePackSeal, profile EvidenceTrustProfile, explicitPath, objectPath string, now time.Time) (string, string, []string) {
	return verifyStorageDocument(seal, profile, explicitPath, objectPath, now, nil, nil)
}

func verifyStorageReceiptForSeal(seal EvidencePackSeal, profile EvidenceTrustProfile, explicitPath, objectPath string, now time.Time, cfg *EvidencePackTrustConfig, verifiedSealKey ed25519.PublicKey) (string, string, []string) {
	if explicitPath == "" && cfg != nil {
		explicitPath = cfg.Storage.Receipt
	}
	if cfg == nil || cfg.StorageWitness == nil {
		return VerifyStorageReceiptForSeal(seal, profile, explicitPath, objectPath, now)
	}
	return verifyStorageDocument(seal, profile, explicitPath, objectPath, now, cfg, verifiedSealKey)
}

func verifyStorageDocument(seal EvidencePackSeal, profile EvidenceTrustProfile, explicitPath, objectPath string, now time.Time, cfg *EvidencePackTrustConfig, verifiedSealKey ed25519.PublicKey) (string, string, []string) {
	profile = NormalizeEvidenceTrustProfile(profile)
	path := explicitPath
	if path == "" && seal.Storage.Receipt != "" {
		// A sender can name its own sidecar but cannot choose which file on the
		// verifier's machine is opened. Resolve the default beside the archive.
		if objectPath != "" {
			path = DefaultStorageReceiptPath(objectPath)
		} else if profileRequiresExternalTrust(profile) {
			return externalProofUnverifiable, seal.Storage.Receipt, []string{"storage receipt location requires --storage-receipt or the original archive"}
		} else {
			return externalProofNotChecked, seal.Storage.Receipt, nil
		}
	}
	if strings.TrimSpace(path) == "" {
		if !profileRequiresExternalTrust(profile) {
			return "local-only", "", nil
		}
		return "missing", "", []string{fmt.Sprintf("%s profile requires storage receipt", profile)}
	}
	receipt, err := ReadStorageReceipt(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "missing", path, []string{fmt.Sprintf("read storage receipt: %v", err)}
		}
		return "invalid", path, []string{fmt.Sprintf("read storage receipt: %v", err)}
	}
	if receipt.Witness != nil {
		status, err := verifyStorageWitness(receipt.Witness, seal, cfg, objectPath, now, verifiedSealKey)
		if err != nil {
			return status, path, []string{err.Error()}
		}
		return status, path, nil
	}
	var errs []string
	if receipt.SchemaVersion != EvidencePackStorageReceiptSchemaS3 && receipt.SchemaVersion != legacyEvidencePackStorageReceiptSchemaS3 {
		errs = append(errs, fmt.Sprintf("unsupported storage receipt schema %q", receipt.SchemaVersion))
	}
	if receipt.StorageType != "s3-object-lock" {
		errs = append(errs, fmt.Sprintf("unsupported storage receipt type %q", receipt.StorageType))
	}
	if receipt.SubjectRoot != seal.MerkleRoot {
		errs = append(errs, "storage receipt subject root mismatch")
	}
	if !strings.EqualFold(receipt.RetentionMode, "COMPLIANCE") {
		errs = append(errs, "customer storage receipt requires COMPLIANCE Object Lock")
	}
	if !receipt.RetainUntil.After(now) {
		errs = append(errs, "storage retention is not active")
	}
	if receipt.Bucket == "" || receipt.Key == "" || receipt.VersionID == "" {
		errs = append(errs, "storage receipt missing bucket, key, or version_id")
	}
	if !validSHA256ReceiptHash(receipt.ObjectHash) {
		errs = append(errs, "storage receipt object_hash must be sha256:<hex>")
	} else if strings.TrimSpace(objectPath) != "" {
		actual, err := HashFile(objectPath)
		if err != nil {
			errs = append(errs, fmt.Sprintf("hash storage object: %v", err))
		} else if !strings.EqualFold(receipt.ObjectHash, actual) {
			errs = append(errs, fmt.Sprintf("storage receipt object_hash mismatch: receipt=%s current=%s", receipt.ObjectHash, actual))
		}
	}
	if seal.Storage.Bucket != "" && receipt.Bucket != seal.Storage.Bucket {
		errs = append(errs, "storage receipt bucket does not match seal storage metadata")
	}
	if len(errs) > 0 {
		return "invalid", path, errs
	}
	// This receipt is unsigned local JSON. Matching metadata and archive bytes
	// establish consistency, not S3 origin or active Object Lock retention.
	if profileRequiresExternalTrust(profile) {
		return externalProofUnverifiable, path, []string{fmt.Sprintf("%s profile requires verified off-host storage: unsigned receipt; storage authenticity and Object Lock NOT CHECKED", profile)}
	}
	return externalProofNotChecked, path, nil
}

func HashFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func sha256HashString(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func validSHA256ReceiptHash(value string) bool {
	hash := strings.TrimPrefix(strings.TrimSpace(value), "sha256:")
	decoded, err := hex.DecodeString(hash)
	return err == nil && len(decoded) == sha256.Size
}
