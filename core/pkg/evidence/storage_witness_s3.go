package evidence

// quantum_posture: The independent storage witness signs its provider readback with Ed25519.

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go/middleware"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
)

// StorageWitnessSource is the operator-controlled scope. Only the object key
// and version ID may be supplied by a caller of the hosted witness.
type StorageWitnessSource struct {
	Endpoint, Region, Bucket, Prefix string
	MinRetentionDays                 int
}

func (s StorageWitnessSource) validate(key, version string) error {
	if !validWitnessOrigin(s.Endpoint) || s.Region == "" {
		return errors.New("storage witness requires a pinned HTTPS origin and region")
	}
	if _, err := witnessRetentionPeriod(s.MinRetentionDays); err != nil {
		return err
	}
	bucket, prefix, err := storageScope("s3://" + s.Bucket + "/" + s.Prefix)
	if err != nil || bucket != s.Bucket || !cleanStorageKey(key) || !strings.HasPrefix(key, prefix) || !validStorageVersion(version) {
		return errors.New("storage witness key or version outside configured S3 scope")
	}
	return nil
}

// WitnessS3ObjectLock uses authenticated, version-specific S3 reads before
// signing. It derives the root from the retrieved index and requires the
// archived entries and seal to agree with it.
func WitnessS3ObjectLock(ctx context.Context, source StorageWitnessSource, key, version string, private ed25519.PrivateKey) (*dsse.Envelope, error) {
	if err := source.validate(key, version); err != nil {
		return nil, err
	}
	if len(private) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid storage witness signing key")
	}
	// A redirect could transfer observation to a different authority. TLS
	// authentication and SigV4 must terminate at the configured S3 origin.
	transport := &http.Transport{Proxy: http.ProxyFromEnvironment, DisableCompression: true, ForceAttemptHTTP2: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	cfg, err := loadS3ObjectLockConfig(ctx, config.WithRegion(source.Region), config.WithHTTPClient(client))
	if err != nil {
		return nil, fmt.Errorf("configure witness provider: %w", err)
	}
	svc := s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(source.Endpoint)
		o.UsePathStyle = true
		// An HTTPS reverse proxy may normalize Accept-Encoding. Keep this
		// transport-only header outside SigV4, as the S3 presigner does. The
		// transport above still reads the response bytes without decompression.
		o.APIOptions = append(o.APIOptions, func(stack *middleware.Stack) error {
			_, err := stack.Finalize.Remove("DisableAcceptEncodingGzip")
			return err
		})
	})
	obj, err := svc.GetObject(ctx, &s3.GetObjectInput{Bucket: &source.Bucket, Key: &key, VersionId: &version})
	if err != nil {
		return nil, fmt.Errorf("read versioned storage object: %w", err)
	}
	defer obj.Body.Close()
	if aws.ToString(obj.VersionId) != version || aws.ToBool(obj.DeleteMarker) {
		return nil, errors.New("S3 returned a different or deleted object version")
	}
	digest, root, err := witnessArchive(obj.Body, aws.ToInt64(obj.ContentLength))
	if err != nil {
		return nil, err
	}
	ret, err := svc.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{Bucket: &source.Bucket, Key: &key, VersionId: &version})
	if err != nil {
		return nil, fmt.Errorf("read versioned storage retention: %w", err)
	}
	if ret.Retention == nil || ret.Retention.RetainUntilDate == nil {
		return nil, errors.New("S3 version has no retain-until date")
	}
	now := time.Now().UTC()
	proof := storageWitnessPayload{Endpoint: source.Endpoint, Bucket: source.Bucket, Key: key, VersionID: version,
		MerkleRoot: root, ArchiveSHA256: digest, RetentionMode: string(ret.Retention.Mode), RetainUntil: ret.Retention.RetainUntilDate.UTC(), ObservedAt: now}
	if err := proof.checkRetention(now, source.MinRetentionDays); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(proof)
	if err != nil {
		return nil, err
	}
	signature := ed25519.Sign(private, dsse.PAE(storageWitnessPayloadType, payload))
	return &dsse.Envelope{PayloadType: storageWitnessPayloadType, Payload: base64.StdEncoding.EncodeToString(payload),
		Signatures: []dsse.Signature{{KeyID: sha256HashString(private.Public().(ed25519.PublicKey)), Sig: base64.StdEncoding.EncodeToString(signature)}}}, nil
}

// witnessArchive hashes the complete S3 response, including tar padding, while
// deriving the Merkle root from the index and checking its entries against the
// bytes in this version. No archive paths are extracted to the witness host.
func witnessArchive(body io.Reader, length int64) (digest, root string, err error) {
	const maxArchive = 64 << 20 // includes tar headers and padding
	if length <= 0 || length > maxArchive {
		return "", "", errors.New("invalid S3 EvidencePack archive length")
	}
	raw := &io.LimitedReader{R: body, N: length + 1}
	h := sha256.New()
	buf := bufio.NewReader(io.TeeReader(raw, h))
	var content io.Reader = buf
	if magic, _ := buf.Peek(2); string(magic) == "\x1f\x8b" {
		gz, err := gzip.NewReader(buf)
		if err != nil {
			return "", "", err
		}
		defer gz.Close()
		content = gz
	}
	decoded := &io.LimitedReader{R: content, N: maxArchive + 1}
	archive := tar.NewReader(decoded)
	var index, sealBytes []byte
	members := make(map[string]string)
	for count := 0; ; count++ {
		entry, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", "", fmt.Errorf("read witnessed tar: %w", err)
		}
		if count >= 16384 {
			return "", "", errors.New("too many witnessed tar entries")
		}
		if entry.Typeflag == tar.TypeDir {
			continue
		}
		name := strings.TrimPrefix(entry.Name, "./")
		if entry.Typeflag != tar.TypeReg || !cleanStorageKey(name) || members[name] != "" {
			return "", "", fmt.Errorf("unsupported or duplicate witnessed tar entry %q", name)
		}
		if entry.Size < 0 || entry.Size > maxArchive {
			return "", "", errors.New("witnessed tar entry exceeds the EvidencePack size limit")
		}
		memberHash := sha256.New()
		switch name {
		case "00_INDEX.json", EvidencePackSealPath:
			if entry.Size > 4<<20 {
				return "", "", errors.New("witnessed index or seal exceeds 4 MiB")
			}
			data, err := io.ReadAll(io.TeeReader(archive, memberHash))
			if err != nil {
				return "", "", err
			}
			if name == "00_INDEX.json" {
				index = data
			} else {
				sealBytes = data
			}
		default:
			if _, err := io.CopyN(memberHash, archive, entry.Size); err != nil {
				return "", "", err
			}
		}
		members[name] = hex.EncodeToString(memberHash.Sum(nil))
	}
	// A tar reader stops at the end marker; continue to EOF so transport
	// errors and gzip trailer failures cannot yield a signed partial digest.
	if _, err := io.Copy(io.Discard, decoded); err != nil {
		return "", "", err
	}
	if decoded.N == 0 || raw.N != 1 {
		return "", "", errors.New("S3 EvidencePack length mismatch or expanded data exceeds limit")
	}
	inventory, err := evidencePackIndexInventory(index)
	if err != nil {
		return "", "", err
	}
	var seal EvidencePackSeal
	if err := json.Unmarshal(sealBytes, &seal); err != nil {
		return "", "", fmt.Errorf("read witnessed pack seal: %w", err)
	}
	if seal.Version != EvidencePackSealVersion || inventory.Roots.MerkleRoot != seal.MerkleRoot || inventory.Roots.IndexHash != seal.IndexHash || inventory.Roots.EntryCount != seal.EntryCount {
		return "", "", errors.New("witnessed seal and index disagree")
	}
	for _, entry := range inventory.Entries {
		hash, ok := members[entry.Path]
		if !ok || hash != strings.TrimPrefix(entry.SHA256, "sha256:") {
			return "", "", fmt.Errorf("witnessed index entry mismatch: %q", entry.Path)
		}
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), inventory.Roots.MerkleRoot, nil
}
