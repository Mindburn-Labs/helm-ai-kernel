package anchor

// quantum_posture: the verifier authenticates classical CMS signatures with
// SHA-2. SHA-1 is used only for the historical ESSCertID certificate lookup.

import (
	"bytes"
	"crypto"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"

	"github.com/github/smimesign/ietf-cms/oid"
	"github.com/github/smimesign/ietf-cms/protocol"
)

// ParseTSARootsPEM loads only CA certificates explicitly provided by the
// operator. The system trust store is never used for timestamp verification.
func ParseTSARootsPEM(data []byte) (*x509.CertPool, error) {
	roots := x509.NewCertPool()
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, errors.New("rfc3161: empty TSA CA file")
	}
	for len(data) != 0 {
		if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("rfc3161: expected PEM CA certificate")
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("rfc3161: invalid PEM CA certificate")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("rfc3161: parse TSA CA: %w", err)
		}
		if !cert.IsCA || !cert.BasicConstraintsValid {
			return nil, errors.New("rfc3161: trust anchor is not a CA certificate")
		}
		roots.AddCert(cert)
		data = bytes.TrimSpace(rest)
	}
	return roots, nil
}

func (token timestampToken) verify(roots *x509.CertPool) error {
	if len(token.cms.SignerInfos) != 1 {
		return errors.New("rfc3161: exactly one CMS timestamp signer is required")
	}
	signer := token.cms.SignerInfos[0]
	if !slices.ContainsFunc(token.cms.DigestAlgorithms, func(alg pkix.AlgorithmIdentifier) bool {
		return alg.Algorithm.Equal(signer.DigestAlgorithm.Algorithm)
	}) {
		return errors.New("rfc3161: signer digest absent from CMS digest algorithms")
	}
	certs, err := token.cms.X509Certificates()
	if err != nil {
		return fmt.Errorf("rfc3161: CMS certificates: %w", err)
	}
	leaf, err := signer.FindCertificate(certs)
	if err != nil {
		return fmt.Errorf("rfc3161: identify CMS signer: %w", err)
	}
	if !timestampSigningLeaf(leaf) {
		return errors.New("rfc3161: signer needs the critical, exclusive timestamping EKU")
	}
	content, err := token.cms.EncapContentInfo.EContentValue()
	if err != nil {
		return err
	}
	if err := verifyTimestampSignature(signer, leaf, content); err != nil {
		return err
	}
	if err := verifyTimestampSignerID(signer.SignedAttrs, leaf); err != nil {
		return err
	}

	intermediates := x509.NewCertPool()
	for _, cert := range certs {
		if !cert.Equal(leaf) {
			intermediates.AddCert(cert)
		}
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates,
		CurrentTime: token.info.GenTime, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}})
	if err != nil {
		return fmt.Errorf("rfc3161: untrusted TSA certificate at token generation time: %w", err)
	}
	return nil
}

func timestampSigningLeaf(leaf *x509.Certificate) bool {
	if leaf.IsCA || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageTimeStamping || len(leaf.UnknownExtKeyUsage) != 0 {
		return false
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) == 0 {
		return false
	}
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 37}) {
			return ext.Critical
		}
	}
	return false
}

// RFC 5652 requires signed content-type and message-digest attributes for
// encapsulated content other than id-data. The getters reject duplicates.
func verifyTimestampSignature(signer protocol.SignerInfo, leaf *x509.Certificate, content []byte) error {
	contentType, err := signer.GetContentTypeAttribute()
	if err != nil || !contentType.Equal(oid.ContentTypeTSTInfo) {
		return errors.New("rfc3161: missing or invalid signed TSTInfo content type")
	}
	hash, err := signer.Hash()
	if err != nil || (hash != crypto.SHA256 && hash != crypto.SHA384 && hash != crypto.SHA512) {
		return errors.New("rfc3161: unsupported CMS digest algorithm")
	}
	alg := signer.X509SignatureAlgorithm()
	if !oid.X509SignatureAlgorithmToDigestAlgorithm[alg].Equal(signer.DigestAlgorithm.Algorithm) {
		return errors.New("rfc3161: inconsistent or unsupported CMS signature algorithm")
	}
	digest := hash.New()
	digest.Write(content)
	claimed, err := signer.GetMessageDigestAttribute()
	if err != nil || !bytes.Equal(claimed, digest.Sum(nil)) {
		return errors.New("rfc3161: CMS digest does not match the TSTInfo")
	}
	signed, err := signer.SignedAttrs.MarshaledForVerification()
	if err != nil {
		return err
	}
	if err := leaf.CheckSignature(alg, signed, signer.Signature); err != nil {
		return fmt.Errorf("rfc3161: invalid CMS signature: %w", err)
	}
	return nil
}

var (
	signingCertificate   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12}
	signingCertificateV2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
)

// RFC 3161 and RFC 5816 bind the TSA's signing certificate in a signed
// ESSCertID or ESSCertIDv2. When both are present both must identify the leaf.
func verifyTimestampSignerID(attrs protocol.Attributes, leaf *x509.Certificate) error {
	if !attrs.HasAttribute(signingCertificate) && !attrs.HasAttribute(signingCertificateV2) {
		return errors.New("rfc3161: missing signed timestamp certificate identifier")
	}
	for _, id := range []asn1.ObjectIdentifier{signingCertificate, signingCertificateV2} {
		if !attrs.HasAttribute(id) {
			continue
		}
		raw, err := attrs.GetOnlyAttributeValueBytes(id)
		if err != nil {
			return fmt.Errorf("rfc3161: timestamp certificate identifier: %w", err)
		}
		var ids struct {
			Certs []struct {
				Algorithm    pkix.AlgorithmIdentifier `asn1:"optional"`
				Hash         []byte
				IssuerSerial struct {
					Issuers []asn1.RawValue
					Serial  *big.Int
				} `asn1:"optional"`
			}
		}
		if rest, err := asn1.Unmarshal(raw.FullBytes, &ids); err != nil || len(rest) != 0 || len(ids.Certs) == 0 {
			return errors.New("rfc3161: malformed timestamp certificate identifier")
		}
		certID := ids.Certs[0]
		var digest []byte
		if id.Equal(signingCertificate) {
			if len(certID.Algorithm.Algorithm) != 0 {
				return errors.New("rfc3161: invalid ESSCertID algorithm")
			}
			h := sha1.Sum(leaf.Raw)
			digest = h[:]
		} else {
			hash := crypto.SHA256 // ESSCertIDv2 DEFAULT
			if len(certID.Algorithm.Algorithm) != 0 {
				hash = oid.DigestAlgorithmToCryptoHash[certID.Algorithm.Algorithm.String()]
			}
			if hash != crypto.SHA256 && hash != crypto.SHA384 && hash != crypto.SHA512 {
				return errors.New("rfc3161: unsupported ESSCertIDv2 algorithm")
			}
			h := hash.New()
			h.Write(leaf.Raw)
			digest = h.Sum(nil)
		}
		if !bytes.Equal(digest, certID.Hash) {
			return errors.New("rfc3161: signed certificate hash does not match the TSA signer")
		}
		if certID.IssuerSerial.Serial != nil {
			matches := false
			for _, name := range certID.IssuerSerial.Issuers {
				if name.Class == asn1.ClassContextSpecific && name.Tag == 4 && bytes.Equal(name.Bytes, leaf.RawIssuer) {
					matches = true
				}
			}
			if !matches || certID.IssuerSerial.Serial.Cmp(leaf.SerialNumber) != 0 {
				return errors.New("rfc3161: signed certificate issuer or serial does not match the TSA signer")
			}
		}
	}
	return nil
}
