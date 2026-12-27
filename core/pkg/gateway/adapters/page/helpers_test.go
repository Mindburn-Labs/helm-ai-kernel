package page

// quantum_posture: signs with a classical Ed25519 key made from a fixed test seed,
// and computes SHA-256 digests and MD5 ETags for a stand-in bucket.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/md5" //nolint:gosec // an ETag, as S3 makes it
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/canonicalize"
)

// store is an S3-compatible bucket: it judges a write's condition and does the
// write under one lock, as R2 does. It does not check signatures.
type store struct {
	*httptest.Server
	mu      sync.Mutex
	objects map[string][]byte
	// A write of this key gets no answer, or this status in place of one:
	// before the write is done, or after it.
	loseKey    string
	loseBefore bool
	loseStatus int
	// Runs once, right after the next read, and may change the objects.
	afterRead func(objects map[string][]byte)
}

func newStore(t *testing.T) *store {
	t.Helper()
	s := &store{objects: map[string][]byte{}}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

func etag(body []byte) string {
	sum := md5.Sum(body) //nolint:gosec // an ETag, as S3 makes it
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

func (s *store) serve(w http.ResponseWriter, r *http.Request) {
	// The gateway's credential reads the releases and writes only the records.
	name, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	allowed := name == "records" || name == "releases" && r.Method == http.MethodGet
	if !allowed || (name == "releases") != strings.HasPrefix(key, "release/") || r.Header.Get("Authorization") == "" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	body, exists := s.objects[key]
	switch r.Method {
	case http.MethodGet:
		if s.afterRead != nil {
			defer s.afterRead(s.objects)
			s.afterRead = nil
		}
		if !exists {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `<Error><Code>NoSuchKey</Code></Error>`)
			return
		}
		w.Header().Set("ETag", etag(body))
		_, _ = w.Write(body)
	case http.MethodPut:
		sent, err := io.ReadAll(r.Body)
		lost := key == s.loseKey
		lose := func() {
			if s.loseStatus == 0 {
				panic(http.ErrAbortHandler)
			}
			if s.loseStatus == http.StatusFound {
				w.Header().Set("Location", s.URL+"/records/elsewhere")
			}
			w.WriteHeader(s.loseStatus)
		}
		if err != nil || lost && s.loseBefore {
			lose()
			return
		}
		match, none := r.Header.Get("If-Match"), r.Header.Get("If-None-Match")
		if none == "*" && exists || match != "" && (!exists || match != etag(body)) || match == "" && none == "" {
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}
		s.objects[key] = sent
		if lost {
			lose()
			return
		}
		w.Header().Set("ETag", etag(sent))
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *store) set(key string, body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if body == nil {
		delete(s.objects, key)
	} else {
		s.objects[key] = body
	}
}

func (s *store) at(key string) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.objects[key])
}

func (s *store) all() map[string][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.objects)
}

const goodPage = `<!doctype html><html lang="en" dir="ltr"><head><meta charset="utf-8"><title>Mara's bread</title>
<meta name="digitalSourceType" content="http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia">
<style>:root{--h-ground:#fff;--h-ink:#111}</style></head><body>
<section data-h="hero"><style>h1{font-size:4rem}</style>
<h1 data-h="hero.title">Bread on <em>Friday</em></h1><img data-h="hero.loaf" src="loaf.png" alt="A loaf">
<p data-h="hero.price"><span data-h-from="offer.loaf.price"></span></p>
<a data-h="hero.buy" data-h-do="buy:loaf">Buy a loaf</a> <a data-h="hero.about" href="/about/">About Mara</a></section>
</body></html>`

const aboutPage = `<!doctype html><html lang="en" dir="ltr"><head><title>About</title>
<meta name="digitalSourceType" content="http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia">
<style>:root{--h-ink:#111}</style></head><body><section data-h="about"><style>p{margin:0}</style>
<p data-h="about.text">Mara bakes. <a href="../index.html#hero">Back</a></p></section></body></html>`

func sum(b []byte) string {
	digest := sha256.Sum256(b)
	return hex.EncodeToString(digest[:])
}

// release puts a made release of the site into the store, screened, and returns
// its digest. edit changes the manifest before its digest is taken.
func (s *store) release(t *testing.T, site, home string, edit func(*Manifest)) string {
	t.Helper()
	files := map[string][]byte{"index.html": []byte(home), "about/index.html": []byte(aboutPage), "loaf.png": []byte("\x89PNG loaf")}
	m := Manifest{Site: site, Kind: Made}
	for _, path := range []string{"index.html", "about/index.html", "loaf.png"} {
		kind := "text/html; charset=utf-8"
		if strings.HasSuffix(path, ".png") {
			kind = "image/png"
		}
		m.Files = append(m.Files, File{Path: path, SHA256: sum(files[path]), Bytes: int64(len(files[path])), Type: kind})
	}
	if edit != nil {
		edit(&m)
	}
	raw, err := canonicalize.JCS(m)
	check(t, err)
	digest := sum(raw)
	s.set("release/"+digest+"/manifest.json", raw)
	for path, body := range files {
		s.set("release/"+digest+"/files/"+path, body)
	}
	s.set("release/"+digest+"/verdict.json", fmt.Appendf(nil, `{"release":%q,"verdict":"pass"}`, digest))
	return digest
}

type credential string

func (c credential) Token(context.Context) (string, error) { return string(c), nil }

var seed = bytes.Repeat([]byte{1}, ed25519.SeedSize)

func testKeys(t *testing.T) *Keys {
	t.Helper()
	keys, err := NewKeys(seed, []ed25519.PublicKey{ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)})
	check(t, err)
	return keys
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
