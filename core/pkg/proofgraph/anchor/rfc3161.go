package anchor

// quantum_posture: RFC 3161 receipts use classical CMS signatures and SHA-256 imprints.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/github/smimesign/ietf-cms/protocol"
	"github.com/github/smimesign/ietf-cms/timestamp"
)

const rfc3161BackendName = "rfc3161"

// RFC3161Backend anchors ProofGraph Merkle roots via RFC 3161 timestamping authorities.
// This provides a standards-based fallback when Sigstore Rekor is unavailable.
type RFC3161Backend struct {
	tsaURL string
	roots  *x509.CertPool
	client *http.Client
}

// RFC3161Option configures the RFC 3161 backend.
type RFC3161Option func(*RFC3161Backend)

// WithTSARoots pins the trust anchors supplied by the verifier's operator.
func WithTSARoots(roots *x509.CertPool) RFC3161Option {
	return func(r *RFC3161Backend) { r.roots = roots }
}

// WithTSAURL sets the TSA endpoint URL.
func WithTSAURL(url string) RFC3161Option {
	return func(r *RFC3161Backend) {
		r.tsaURL = url
	}
}

// WithRFC3161HTTPClient sets a custom HTTP client.
func WithRFC3161HTTPClient(client *http.Client) RFC3161Option {
	return func(r *RFC3161Backend) {
		r.client = client
	}
}

// NewRFC3161Backend creates a new RFC 3161 timestamping backend.
func NewRFC3161Backend(tsaURL string, opts ...RFC3161Option) *RFC3161Backend {
	r := &RFC3161Backend{
		tsaURL: tsaURL,
		client: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

// Name returns "rfc3161".
func (r *RFC3161Backend) Name() string { return rfc3161BackendName }

// timestampRequest builds a minimal RFC 3161 TimeStampReq ASN.1 structure.
// See RFC 3161 Section 2.4.1.
type timestampRequest struct {
	Version        int
	MessageImprint messageImprint
	CertReq        bool `asn1:"optional"`
}

type messageImprint struct {
	HashAlgorithm algorithmIdentifier
	HashedMessage []byte
}

type algorithmIdentifier struct {
	Algorithm asn1.ObjectIdentifier
}

// SHA-256 OID: 2.16.840.1.101.3.4.2.1
var oidSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}

// Anchor submits the Merkle root hash to an RFC 3161 TSA.
func (r *RFC3161Backend) Anchor(ctx context.Context, req AnchorRequest) (*AnchorReceipt, error) {
	// Compute SHA-256 of the Merkle root for the timestamp request.
	rootBytes, err := hex.DecodeString(req.MerkleRoot)
	if err != nil || len(rootBytes) != sha256.Size {
		return nil, fmt.Errorf("rfc3161: invalid SHA-256 merkle root")
	}
	digest := sha256.Sum256(rootBytes)

	// Build ASN.1 TimeStampReq
	tsReq := timestampRequest{
		Version: 1,
		MessageImprint: messageImprint{
			HashAlgorithm: algorithmIdentifier{
				Algorithm: oidSHA256,
			},
			HashedMessage: digest[:],
		},
		CertReq: true,
	}

	reqBody, err := asn1.Marshal(tsReq)
	if err != nil {
		return nil, fmt.Errorf("rfc3161: marshal timestamp request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, r.tsaURL, bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("rfc3161: create request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/timestamp-query")

	resp, err := r.client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("rfc3161: submit request: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxTimestampResponse+1))
	if err != nil {
		return nil, fmt.Errorf("rfc3161: read response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("rfc3161: unexpected status %d", resp.StatusCode)
	}

	token, err := parseTimestamp(respBody, req.MerkleRoot)
	if err != nil {
		return nil, err
	}
	if r.roots != nil {
		if err := token.verify(r.roots); err != nil {
			return nil, err
		}
	}
	// Retain the exact response and the time actually issued by the TSA.
	receipt := &AnchorReceipt{
		Backend:        rfc3161BackendName,
		Request:        req,
		LogID:          r.tsaURL,
		LogIndex:       0, // RFC 3161 doesn't have log indices
		IntegratedTime: token.info.GenTime.UTC(),
		// The DER token lives base64-encoded in Signature; raw DER must never
		// enter RawResponse (json.RawMessage), or seal canonicalization fails.
		Signature: base64.StdEncoding.EncodeToString(respBody),
	}
	receipt.ReceiptHash = receipt.ComputeReceiptHash()

	return receipt, nil
}

// Verify authenticates the timestamp, its Merkle-root imprint and its issuance
// time using only verifier-owned trust anchors. It does not contact the TSA.
func (r *RFC3161Backend) Verify(_ context.Context, receipt *AnchorReceipt) error {
	if receipt == nil || receipt.Backend != rfc3161BackendName {
		return fmt.Errorf("rfc3161: receipt backend mismatch")
	}
	if receipt.Signature == "" || len(receipt.Signature) > base64.StdEncoding.EncodedLen(maxTimestampResponse) {
		return fmt.Errorf("rfc3161: empty or oversized timestamp token")
	}
	der, err := base64.StdEncoding.DecodeString(receipt.Signature)
	if err != nil {
		return fmt.Errorf("rfc3161: decode timestamp token: %w", err)
	}
	token, err := parseTimestamp(der, receipt.Request.MerkleRoot)
	if err != nil {
		return err
	}
	if r.roots == nil {
		return fmt.Errorf("%w: RFC 3161 TSA root not configured; signature and trust NOT CHECKED", ErrVerificationUnavailable)
	}
	if receipt.LogID != r.tsaURL || !receipt.IntegratedTime.Equal(token.info.GenTime) {
		return fmt.Errorf("rfc3161: receipt endpoint or integrated_time does not match the configured TSA and token")
	}
	return token.verify(r.roots)
}

const maxTimestampResponse = 1 << 20

type timestampToken struct {
	cms  *protocol.SignedData
	info timestamp.Info
}

func parseTimestamp(der []byte, root string) (timestampToken, error) {
	var token timestampToken
	if len(der) > maxTimestampResponse {
		return token, fmt.Errorf("rfc3161: oversized timestamp response")
	}
	var resp timeStampResp
	if rest, err := asn1.Unmarshal(der, &resp); err == nil && len(rest) == 0 {
		if resp.Status.Status != 0 && resp.Status.Status != 1 {
			return token, fmt.Errorf("rfc3161: timestamp response not granted (status %d)", resp.Status.Status)
		}
		der = resp.TimeStampToken.FullBytes
	}
	var ci protocol.ContentInfo
	if rest, err := asn1.Unmarshal(der, &ci); err != nil || len(rest) != 0 {
		return token, fmt.Errorf("rfc3161: malformed timestamp token")
	}
	sd, err := ci.SignedDataContent()
	if err != nil {
		return token, fmt.Errorf("rfc3161: parse CMS SignedData: %w", err)
	}
	info, err := timestamp.ParseInfo(sd.EncapContentInfo)
	if err != nil {
		return token, fmt.Errorf("rfc3161: parse TSTInfo: %w", err)
	}
	if info.Version != 1 || info.GenTime.IsZero() {
		return token, fmt.Errorf("rfc3161: invalid TSTInfo version or generation time")
	}
	for _, extension := range info.Extensions {
		if extension.Critical {
			return token, fmt.Errorf("rfc3161: unsupported critical TSTInfo extension %s", extension.Id)
		}
	}
	rootBytes, err := hex.DecodeString(root)
	if err != nil || len(rootBytes) != sha256.Size {
		return token, fmt.Errorf("rfc3161: invalid SHA-256 merkle root")
	}
	digest := sha256.Sum256(rootBytes)
	imprint := info.MessageImprint
	if !imprint.HashAlgorithm.Algorithm.Equal(oidSHA256) || !bytes.Equal(imprint.HashedMessage, digest[:]) {
		return token, fmt.Errorf("rfc3161: timestamp token does not bind merkle root %s", root)
	}
	return timestampToken{cms: sd, info: info}, nil
}
