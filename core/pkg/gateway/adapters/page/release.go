package page

// quantum_posture: SHA-256 binds a release to its manifest and the manifest to
// every file. No signature and no post-quantum claim here.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"golang.org/x/sync/errgroup"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/canonicalize"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

const (
	maxRecord      = 1 << 20   // the edge reads no longer manifest or record
	maxFile        = 25 << 20  // the edge serves no longer file
	maxReleaseSize = 100 << 20 // what one Prepare can read back in its time
	readers        = 8
)

var digestForm = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Release kinds: a page HELM made, and a site brought from elsewhere.
const (
	Made     = "made"
	Imported = "imported"
)

// Manifest is release/{digest}/manifest.json (helm.release.v1), in canonical
// JSON (RFC 8785). The digest is SHA-256 of its bytes.
type Manifest struct {
	Site  string `json:"site"`
	Kind  string `json:"kind"`
	Files []File `json:"files"`
}

// File is one file of a release, at release/{digest}/files/{path}.
type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
	Type   string `json:"type"`
}

func (m *Manifest) paths() map[string]bool {
	paths := make(map[string]bool, len(m.Files))
	for _, f := range m.Files {
		paths[f.Path] = true
	}
	return paths
}

func (f File) page() bool { return mediaType(f.Type) == "text/html" }

// typeForm keeps a type to what every reader takes for the same type.
var typeForm = regexp.MustCompile(`^[a-z]+/[a-z0-9][a-z0-9.+-]*(?:; ?[a-z]+=(?:[A-Za-z0-9._-]+|"[A-Za-z0-9., _-]+"))*$`)

func mediaType(contentType string) string {
	essence, _, _ := strings.Cut(contentType, ";")
	return strings.ToLower(strings.TrimSpace(essence))
}

// checkVerdict refuses a release that screening did not pass. It runs again at
// dispatch, because an approval can wait for days and screening can change its
// mind meanwhile.
func checkVerdict(ctx context.Context, b *bucket, digest string) error {
	raw, _, err := b.get(ctx, b.releases, "release/"+digest+"/verdict.json", maxRecord)
	if errors.Is(err, errAbsent) {
		return adapters.Refuse(contracts.ReasonPreconditionFailed, "release %s has not been screened", digest)
	}
	if err != nil {
		return err
	}
	var verdict struct {
		Release string `json:"release"`
		Verdict string `json:"verdict"`
	}
	if json.Unmarshal(raw, &verdict) != nil || verdict.Release != digest || verdict.Verdict != "pass" {
		return adapters.Refuse(contracts.ReasonPreconditionFailed, "screening did not pass release %s", digest)
	}
	return nil
}

// checkRelease reads the whole release back: every file is there with its digest,
// and every page keeps to its format.
func checkRelease(ctx context.Context, b *bucket, site, digest string) error {
	raw, _, err := b.get(ctx, b.releases, "release/"+digest+"/manifest.json", maxRecord)
	if errors.Is(err, errAbsent) || errors.Is(err, errTooLarge) {
		return adapters.Refuse(contracts.ReasonPreconditionFailed, "release %s has no readable manifest", digest)
	}
	if err != nil {
		return err
	}
	if hexSum(raw) != digest {
		return adapters.Refuse(contracts.ReasonPreconditionFailed, "the manifest of release %s has another digest", digest)
	}
	manifest, err := parseManifest(raw)
	if err != nil {
		return adapters.Refuse(contracts.ReasonPreconditionFailed, "release %s: %v", digest, err)
	}
	if manifest.Site != site {
		return adapters.Refuse(contracts.ReasonPreconditionFailed, "release %s was made for another site", digest)
	}

	files := manifest.paths()
	group, ctx := errgroup.WithContext(ctx)
	group.SetLimit(readers)
	for _, file := range manifest.Files {
		group.Go(func() error {
			body, _, err := b.get(ctx, b.releases, "release/"+digest+"/files/"+file.Path, file.Bytes)
			if errors.Is(err, errAbsent) || errors.Is(err, errTooLarge) || err == nil && (int64(len(body)) != file.Bytes || hexSum(body) != file.SHA256) {
				return adapters.Refuse(contracts.ReasonPreconditionFailed, "%s is missing from release %s or is not the file its manifest names", file.Path, digest)
			}
			if err != nil {
				return err
			}
			if !file.page() {
				return nil
			}
			if err := checkPage(files, manifest.Kind, file.Path, body); err != nil {
				return adapters.Refuse(contracts.ReasonPreconditionFailed, "%s: %v", file.Path, err)
			}
			return nil
		})
	}
	return group.Wait()
}

func hexSum(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func parseManifest(raw []byte) (*Manifest, error) {
	var m Manifest
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&m); err != nil {
		return nil, errors.New("the manifest is not a helm.release.v1")
	}
	// Any other spelling, such as a second list under "Files", could be read
	// differently by the edge.
	if canonical, err := canonicalize.JCS(m); err != nil || !bytes.Equal(canonical, raw) {
		return nil, errors.New("the manifest is not canonical JSON")
	}
	if m.Kind != Made && m.Kind != Imported {
		return nil, errors.New("the manifest says neither made nor imported")
	}
	seen := make(map[string]bool, len(m.Files))
	home, total := false, int64(0)
	for _, f := range m.Files {
		if !validPath(f.Path) || seen[f.Path] || !digestForm.MatchString(f.SHA256) || f.Bytes < 0 || f.Bytes > maxFile || !typeForm.MatchString(f.Type) {
			return nil, errors.New("the manifest names a file the edge would not serve")
		}
		seen[f.Path] = true
		total += f.Bytes
		home = home || f.Path == "index.html" && f.page()
	}
	switch {
	case !home:
		return nil, errors.New("there is no index.html, so the address would show nothing")
	case total > maxReleaseSize:
		return nil, errors.New("the release is over 100 MiB")
	}
	return &m, nil
}

// validPath is the edge's rule: relative, no empty or dot segment, and ~h is the
// edge's own.
func validPath(path string) bool {
	if len(path) > 512 || strings.ContainsFunc(path, func(r rune) bool { return r < 0x20 || r == 0x7f || r == '\\' }) {
		return false
	}
	for i, part := range strings.Split(path, "/") {
		if part == "" || part == "." || part == ".." || i == 0 && part == "~h" {
			return false
		}
	}
	return true
}
