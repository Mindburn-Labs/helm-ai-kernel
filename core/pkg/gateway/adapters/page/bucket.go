package page

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

var (
	// errAbsent: the bucket holds no such object.
	errAbsent = errors.New("the object does not exist")
	// errTooLarge: the object is longer than what was asked for allows.
	errTooLarge = errors.New("the object is too large")
	// errChanged: the write's condition did not hold, so nothing was written.
	errChanged = errors.New("someone else wrote the object first")
	// errRefused: the gateway or the store refused the write, so nothing was
	// written.
	errRefused = errors.New("the write was refused")
)

// bucket is the two page buckets under one operation's credential.
type bucket struct {
	creds             adapters.TokenSource
	client            *s3.Client
	releases, records string
}

func (a *Adapter) bucket(ctx context.Context, creds adapters.TokenSource) (*bucket, error) {
	token, err := creds.Token(ctx)
	if err != nil {
		return nil, err
	}
	id, secret, ok := strings.Cut(token, ":")
	if !ok || id == "" || secret == "" {
		return nil, errors.New("the page buckets' credential is not an access key id and a secret")
	}
	return &bucket{creds: creds, releases: a.cfg.Releases, records: a.cfg.Records, client: s3.New(s3.Options{
		Region: "auto", BaseEndpoint: aws.String(a.cfg.Endpoint), UsePathStyle: true, HTTPClient: a.cfg.HTTP,
		Credentials: credentials.NewStaticCredentialsProvider(id, secret, ""),
		// A write whose answer was lost may have been done. Sent again, it would
		// fail its own condition and pass for a write that never happened.
		Retryer: aws.NopRetryer{},
		// R2 has no use for the SDK's own checksums, which not every
		// S3-compatible store accepts. Digests are checked here.
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	})}, nil
}

// get returns an object of at most limit bytes and its version.
func (b *bucket) get(ctx context.Context, name, key string, limit int64) (body []byte, version string, err error) {
	out, err := b.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &name, Key: &key})
	if status(err) == http.StatusNotFound {
		return nil, "", errAbsent
	}
	if err != nil {
		return nil, "", fmt.Errorf("read %s: %w", key, err)
	}
	defer func() { _ = out.Body.Close() }()
	body, err = io.ReadAll(io.LimitReader(out.Body, limit+1))
	switch {
	case err != nil:
		return nil, "", fmt.Errorf("read %s: %w", key, err)
	case int64(len(body)) > limit:
		return nil, "", errTooLarge
	}
	return body, aws.ToString(out.ETag), nil
}

// put writes a record only if it still has this version, or, for "", only if
// there is none. The store judges the condition inside the write, so of two
// writers one wins. Any error but errChanged and errRefused leaves open whether
// the write happened.
func (b *bucket) put(ctx context.Context, key string, body []byte, version string) error {
	// Screening and reading the release took time, and a stop can have come in it.
	// So each write asks again, and does not happen without an answer.
	if _, err := b.creds.Token(ctx); err != nil {
		return fmt.Errorf("%w: %w", errRefused, adapters.NoCredential(err, "the gateway no longer gives the page buckets' credential"))
	}
	in := &s3.PutObjectInput{Bucket: &b.records, Key: &key, Body: bytes.NewReader(body), ContentType: aws.String("application/json")}
	if version == "" {
		in.IfNoneMatch = aws.String("*")
	} else {
		in.IfMatch = &version
	}
	_, err := b.client.PutObject(ctx, in)
	switch code := status(err); {
	case err == nil:
		return nil
	case code == http.StatusPreconditionFailed:
		return errChanged
	case code >= 400 && code < 500 && code != http.StatusRequestTimeout:
		return fmt.Errorf("%w: %w", errRefused, err)
	default:
		return fmt.Errorf("write %s: %w", key, err)
	}
}

// status is the store's HTTP answer to a failed call, or 0 when there was none.
func status(err error) int {
	if response, ok := errors.AsType[*smithyhttp.ResponseError](err); ok {
		return response.HTTPStatusCode()
	}
	return 0
}
