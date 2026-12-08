package evidence

// quantum_posture: TLS and Ed25519 fixtures test the classical storage witness.

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
)

func witnessFixture(t *testing.T) ([]byte, EvidencePackSeal, string, *FileDevEvidenceSigner) {
	t.Helper()
	dir := writeSealTestPack(t, map[string][]byte{"event.json": []byte(`{"ok":true}`)})
	signer, err := NewFileDevEvidenceSigner(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seal, err := SealEvidencePack(context.Background(), dir, SealEvidencePackOptions{
		Profile:     EvidenceTrustProfileDevLocal,
		Signer:      struct{ EvidenceSigner }{signer},
		TrustConfig: &EvidencePackTrustConfig{},
		Storage:     EvidencePackSealStorage{Type: "s3", URI: "s3://audit/release/"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	writer := tar.NewWriter(&buf)
	for _, name := range []string{"event.json", "00_INDEX.json", EvidencePackSealPath} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := writer.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), *seal, dir, signer
}

func TestStorageWitnessAuthenticatedVersionAndOfflineVerification(t *testing.T) {
	archive, seal, packDir, packSigner := witnessFixture(t)
	archivePath := filepath.Join(t.TempDir(), "pack.tar")
	if err := os.WriteFile(archivePath, archive, 0600); err != nil {
		t.Fatal(err)
	}
	returnedVersion, mode := "v17", "COMPLIANCE"
	storedBytes := archive
	until := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	var reads []string
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Authorization"), "accept-encoding") {
			http.Error(w, "proxy normalized signed Accept-Encoding", http.StatusForbidden)
			return
		}
		if r.Method != "GET" || r.URL.Path != "/audit/release/pack.tar" || r.URL.Query().Get("versionId") != "v17" || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=witness/") {
			http.Error(w, "wrong S3 read or missing SigV4", 403)
			return
		}
		if r.URL.Query().Has("retention") {
			reads = append(reads, "retention")
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprintf(w, "<Retention><Mode>%s</Mode><RetainUntilDate>%s</RetainUntilDate></Retention>", mode, until.Format(time.RFC3339))
			return
		}
		reads = append(reads, "bytes")
		w.Header().Set("Content-Length", fmt.Sprint(len(storedBytes)))
		w.Header().Set("x-amz-version-id", returnedVersion)
		_, _ = w.Write(storedBytes)
	}))
	defer provider.Close()
	original := loadS3ObjectLockConfig
	loadS3ObjectLockConfig = func(context.Context, ...func(*config.LoadOptions) error) (aws.Config, error) {
		return aws.Config{Region: "us-east-1", Credentials: credentials.NewStaticCredentialsProvider("witness", "fixture", ""), HTTPClient: provider.Client()}, nil
	}
	t.Cleanup(func() { loadS3ObjectLockConfig = original })
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	source := StorageWitnessSource{Endpoint: provider.URL, Bucket: "audit", Prefix: "release/", Region: "us-east-1"}
	get := func() (*dsse.Envelope, error) {
		return WitnessS3ObjectLock(context.Background(), source, "release/pack.tar", "v17", private)
	}
	envelope, err := get()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(reads, ",") != "bytes,retention" {
		t.Fatalf("S3 requests %v", reads)
	}
	payload, _ := envelope.DecodeB64Payload()
	var proof storageWitnessPayload
	if err := json.Unmarshal(payload, &proof); err != nil {
		t.Fatal(err)
	}
	if proof.ArchiveSHA256 != fmt.Sprintf("sha256:%x", sha256.Sum256(archive)) || proof.MerkleRoot != seal.MerkleRoot || proof.VersionID != "v17" || !proof.RetainUntil.Equal(until) {
		t.Fatalf("unbound proof %+v", proof)
	}
	cfg := EvidencePackTrustConfig{StorageWitness: &StorageWitnessTrust{Endpoint: provider.URL, PublicKey: hex.EncodeToString(pub)}, Storage: EvidencePackSealStorage{Type: "s3", URI: seal.Storage.URI}}
	cfg.TrustedKeys = map[string]string{seal.Signer.KeyID: packSigner.PublicKeyHex()}
	proofPath := filepath.Join(t.TempDir(), "proof.json")
	write := func(e dsse.Envelope) {
		t.Helper()
		data, _ := json.Marshal(e)
		if err := os.WriteFile(proofPath, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(*envelope)
	receipt, err := ReadStorageReceipt(proofPath)
	if err != nil || receipt.Witness == nil || receipt.Witness.Payload != envelope.Payload {
		t.Fatalf("reading signed witness changed its payload: %v", err)
	}
	if err := WriteStorageReceipt(proofPath, *receipt); err != nil {
		t.Fatal(err)
	}
	expect := func(t *testing.T, c *EvidencePackTrustConfig, s EvidencePackSeal, file string, now time.Time, want string) {
		t.Helper()
		status, _, errs := verifyStorageReceiptForSeal(s, EvidenceTrustProfileCustomer, proofPath, file, now, c, packSigner.publicKey)
		if status != want || (len(errs) == 0) != (want == "verified") {
			t.Fatalf("got %s %v, want %s", status, errs, want)
		}
	}
	now := time.Now().UTC()
	configPath := filepath.Join(t.TempDir(), "trust.yaml")
	if _, err := SaveEvidencePackTrustConfigWithPath(configPath, "", cfg); err != nil {
		t.Fatal(err)
	}
	result := VerifyEvidencePackSeal(packDir, VerifyEvidencePackSealOptions{ConfigPath: configPath, StorageReceiptPath: proofPath, StorageObjectPath: archivePath, Now: now})
	if result.State != "valid" || result.StorageStatus != "verified" {
		t.Fatalf("native verifier failed: %+v", result)
	}

	if seal.Signer.PublicKey != "" {
		t.Fatal("fixture unexpectedly embeds a public key")
	}
	for _, source := range []string{"environment", "normalized trusted key", "missing verified signer"} {
		t.Run(source, func(t *testing.T) {
			testCfg := cfg
			testCfg.StorageWitness = &StorageWitnessTrust{Endpoint: provider.URL, PublicKey: packSigner.PublicKeyHex()}
			testCfg.TrustedKeys = nil
			sameKey, err := WitnessS3ObjectLock(context.Background(), StorageWitnessSource{Endpoint: provider.URL, Bucket: "audit", Prefix: "release/", Region: "us-east-1"}, "release/pack.tar", "v17", packSigner.privateKey)
			if err != nil {
				t.Fatal(err)
			}
			write(*sameKey)
			defer write(*envelope)
			t.Setenv("HELM_EVIDENCE_TRUSTED_PUBLIC_KEY_HEX", "")
			t.Setenv("HELM_EVIDENCE_SIGNER_PUBLIC_KEY_HEX", "")
			normalized := " " + strings.ToUpper(packSigner.PublicKeyHex()) + " "
			wantStatus := "invalid"
			switch source {
			case "environment":
				t.Setenv("HELM_EVIDENCE_TRUSTED_PUBLIC_KEY_HEX", normalized)
			case "normalized trusted key":
				testCfg.TrustedKeys = map[string]string{seal.Signer.KeyID: normalized}
			default:
				wantStatus = "unverifiable"
			}
			result := VerifyEvidencePackSeal(packDir, VerifyEvidencePackSealOptions{TrustConfig: &testCfg, StorageReceiptPath: proofPath, StorageObjectPath: archivePath})
			if result.StorageStatus != wantStatus || result.SignatureValid != (source != "missing verified signer") {
				t.Fatalf("unproven independence admitted: %+v", result)
			}
		})
	}
	expect(t, &cfg, seal, archivePath, now, "verified")
	expect(t, nil, seal, archivePath, now, "unverifiable")
	expect(t, &cfg, seal, "", now, "unverifiable")
	expect(t, &cfg, seal, archivePath, until, "invalid")
	bad := cfg
	bad.Storage.URI = "s3://audit/release-wrong"
	expect(t, &bad, seal, archivePath, now, "invalid")
	bad = cfg
	bad.Storage.Key = "release/other.tar"
	expect(t, &bad, seal, archivePath, now, "invalid")
	bad = cfg
	bad.StorageWitness = &StorageWitnessTrust{Endpoint: "https://other.invalid", PublicKey: hex.EncodeToString(pub)}
	expect(t, &bad, seal, archivePath, now, "invalid")
	bad = cfg
	stricter := *cfg.StorageWitness
	stricter.MinRetentionDays = 399
	bad.StorageWitness = &stricter
	expect(t, &bad, seal, archivePath, now, "invalid")
	bad = cfg
	bad.StorageWitness = &StorageWitnessTrust{Endpoint: provider.URL, PublicKey: strings.Repeat("cd", 32)}
	expect(t, &bad, seal, archivePath, now, "invalid")
	badSeal := seal
	badSeal.MerkleRoot = strings.Repeat("d", 64)
	expect(t, &cfg, badSeal, archivePath, now, "invalid")
	changedPath := filepath.Join(t.TempDir(), "other.tar")
	if err := os.WriteFile(changedPath, append(bytes.Clone(archive), 0), 0600); err != nil {
		t.Fatal(err)
	}
	expect(t, &cfg, seal, changedPath, now, "invalid")
	modify := func(data []byte, resign bool) dsse.Envelope {
		altered := *envelope
		altered.Signatures = append([]dsse.Signature(nil), envelope.Signatures...)
		altered.Payload = base64.StdEncoding.EncodeToString(data)
		if resign {
			altered.Signatures[0].Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(private, dsse.PAE(envelope.PayloadType, data)))
		}
		return altered
	}
	for _, tc := range []struct {
		name   string
		data   []byte
		resign bool
	}{
		{"version substitution", bytes.Replace(payload, []byte("v17"), []byte("v18"), 1), false},
		{"unknown signed field", append([]byte(`{"extra":true,`), payload[1:]...), true},
		{"duplicate signed field", append([]byte(`{"version_id":"v99",`), payload[1:]...), true},
		{"case-folded field", bytes.Replace(payload, []byte("version_id"), []byte("Version_Id"), 1), true},
		{"null version", bytes.Replace(payload, []byte(`"v17"`), []byte(`"null"`), 1), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write(modify(tc.data, tc.resign))
			expect(t, &cfg, seal, archivePath, now, "invalid")
		})
	}
	write(*envelope)
	for _, tc := range []struct {
		name   string
		change func()
	}{
		{"different S3 version", func() { returnedVersion = "later" }},
		{"no S3 version", func() { returnedVersion = "" }},
		{"governance retention", func() { mode = "GOVERNANCE" }},
		{"short retention", func() { until = time.Now().Add(time.Hour) }},
		{"expired retention", func() { until = time.Now().Add(-time.Hour) }},
		{"changed indexed bytes", func() { storedBytes = bytes.Replace(archive, []byte(`{"ok":true}`), []byte(`{"no":true}`), 1) }},
		{"changed stored seal root", func() {
			storedBytes = bytes.Replace(archive, []byte(seal.MerkleRoot), []byte(strings.Repeat("b", 64)), 1)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			returnedVersion, mode = "v17", "COMPLIANCE"
			until = time.Now().UTC().Add(48 * time.Hour)
			storedBytes = archive
			tc.change()
			if got, err := get(); got != nil || err == nil {
				t.Fatalf("unexpected signature: %v %v", got, err)
			}
		})
	}
}

func TestStorageWitnessSourceIsOperatorScoped(t *testing.T) {
	src := StorageWitnessSource{Endpoint: "https://evidence.invalid", Region: "us-east-1", Bucket: "audit", Prefix: "release"}
	for _, pair := range [][2]string{{"release2/pack.tar", "v1"}, {"release/../outside", "v1"}, {"release/pack.tar", "null"}, {"release/pack.tar", ""}, {"release/pack.tar", " v1"}} {
		if err := src.validate(pair[0], pair[1]); err == nil {
			t.Errorf("accepted %q", pair)
		}
	}
	for _, endpoint := range []string{"http://evidence.invalid", "https://user@evidence.invalid", "https://evidence.invalid/path", "https://evidence.invalid?other", "https://evidence.invalid#other"} {
		src.Endpoint = endpoint
		if err := src.validate("release/pack.tar", "v1"); err == nil {
			t.Errorf("accepted %s", endpoint)
		}
	}
}

func TestStorageWitnessRejectsIncompleteTarEntry(t *testing.T) {
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	if err := w.WriteHeader(&tar.Header{Name: "partial", Size: 16}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("short")); err != nil {
		t.Fatal(err)
	}
	if digest, root, err := witnessArchive(bytes.NewReader(buf.Bytes()), int64(buf.Len())); err == nil || digest != "" || root != "" {
		t.Fatalf("truncated tar produced digest %q, root %q, error %v", digest, root, err)
	}
}

func TestStorageReceiptLocationComesFromVerifier(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "pack.tar")
	hostFile := filepath.Join(t.TempDir(), "private.json")
	if err := os.WriteFile(hostFile, []byte("this host file is not proof"), 0600); err != nil {
		t.Fatal(err)
	}
	seal := EvidencePackSeal{Storage: EvidencePackSealStorage{Receipt: hostFile}}
	status, path, _ := VerifyStorageReceiptForSeal(seal, EvidenceTrustProfileCustomer, "", archive, time.Now())
	if status != "missing" || path != DefaultStorageReceiptPath(archive) {
		t.Fatalf("untrusted receipt selected: %s %s", status, path)
	}
	status, _, _ = VerifyStorageReceiptForSeal(seal, EvidenceTrustProfileCustomer, "", "", time.Now())
	if status != "unverifiable" {
		t.Fatalf("untrusted receipt opened without a verifier-selected file: %s", status)
	}
	status, path, _ = VerifyStorageReceiptForSeal(seal, EvidenceTrustProfileCustomer, hostFile, archive, time.Now())
	if status != "invalid" || path != hostFile {
		t.Fatalf("explicit file was not checked: %s %s", status, path)
	}
}
