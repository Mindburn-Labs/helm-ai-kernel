// Package localconsole serves an optional page on this computer that shows what
// coding agents asked the Kernel for and what it answered.
//
// It is not part of the trusted core: it reads the records the pre-tool hook
// left and decides nothing. It listens on loopback alone, sends nothing out,
// and answers no request that does not come from its own page.
package localconsole

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// door lets the console's own page in and nobody else.
//
// Any page in the same browser can send requests to a port on this computer,
// and with a name that resolves to 127.0.0.1 it can also read the answers. So
// every request must name this address as its host; every request for data must
// carry a key that only the page holds; and there is no cookie, because a
// browser sends a cookie of 127.0.0.1 to every port on it.
//
// The key comes from a link with a one-time code after the #, which a browser
// sends to no server. A program that runs with the person's own rights can
// still read the page's key out of the browser: this door keeps out pages and
// other users, not such a program.
type door struct {
	hosts map[string]bool
	now   func() time.Time

	mu    sync.Mutex
	codes map[[sha256.Size]byte]time.Time // valid until
	keys  map[[sha256.Size]byte]time.Time // last used
}

const (
	codeLife = 10 * time.Minute
	keyIdle  = 12 * time.Hour
	maxKeys  = 16
)

func newDoor(addr net.Addr, now func() time.Time) (*door, error) {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok || !tcp.IP.IsLoopback() {
		return nil, errors.New("the console listens on loopback alone")
	}
	_, port, err := net.SplitHostPort(tcp.String())
	if err != nil {
		return nil, err
	}
	return &door{
		hosts: map[string]bool{tcp.String(): true, net.JoinHostPort("localhost", port): true},
		now:   now,
		codes: map[[sha256.Size]byte]time.Time{},
		keys:  map[[sha256.Size]byte]time.Time{},
	}, nil
}

func newSecret() string {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw) // crypto/rand.Read never fails; it ends the process.
	return base64.RawURLEncoding.EncodeToString(raw)
}

// newCode makes a code that opens the door once. There is one at a time: a link
// that was printed or opened before stops working.
func (d *door) newCode() string {
	code := newSecret()
	d.mu.Lock()
	defer d.mu.Unlock()
	clear(d.codes)
	d.codes[sha256.Sum256([]byte(code))] = d.now().Add(codeLife)
	return code
}

// open spends a code for a key.
func (d *door) open(code string) (string, bool) {
	sum := sha256.Sum256([]byte(code))
	d.mu.Lock()
	defer d.mu.Unlock()
	until, ok := d.codes[sum]
	delete(d.codes, sum)
	if !ok || d.now().After(until) {
		return "", false
	}
	if len(d.keys) >= maxKeys {
		var oldest [sha256.Size]byte
		var when time.Time
		for key, used := range d.keys {
			if when.IsZero() || used.Before(when) {
				oldest, when = key, used
			}
		}
		delete(d.keys, oldest)
	}
	key := newSecret()
	d.keys[sha256.Sum256([]byte(key))] = d.now()
	return key, true
}

func (d *door) knows(key string) bool {
	sum := sha256.Sum256([]byte(key))
	d.mu.Lock()
	defer d.mu.Unlock()
	for known, used := range d.keys {
		if subtle.ConstantTimeCompare(known[:], sum[:]) != 1 {
			continue
		}
		if d.now().Sub(used) > keyIdle {
			delete(d.keys, known)
			return false
		}
		d.keys[known] = d.now()
		return true
	}
	return false
}

// policy lets the page load its own files and talk to its own address, and
// nothing else: no other origin, no inline script, no form, no frame.
const policy = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'"

func setHeaders(h http.Header) {
	h.Set("Content-Security-Policy", policy)
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cross-Origin-Embedder-Policy", "require-corp")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), clipboard-read=()")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cache-Control", "no-store")
}

// sameOrigin is false for a request another page made. A browser sets these
// headers itself, and no page can change them.
func (d *door) sameOrigin(r *http.Request) bool {
	if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host {
		return false
	}
	site := r.Header.Get("Sec-Fetch-Site")
	return site == "" || site == "same-origin" || (site == "none" && r.Method == http.MethodGet)
}

// guard wraps every route. Routes under /api/ need the page's key.
func (d *door) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setHeaders(w.Header())
		if !d.hosts[r.Host] {
			refuse(w, http.StatusMisdirectedRequest, "wrong_host", "This address does not belong to the console.")
			return
		}
		api := strings.HasPrefix(r.URL.Path, "/api/")
		if (api || r.Method != http.MethodGet && r.Method != http.MethodHead) && !d.sameOrigin(r) {
			refuse(w, http.StatusForbidden, "other_page", "Another page asked. Only the console's own page is answered.")
			return
		}
		if r.Method == http.MethodPost && r.Header.Get("Content-Type") != "application/json" {
			// A form of another page cannot send this type without asking first.
			refuse(w, http.StatusUnsupportedMediaType, "not_json", "Send application/json.")
			return
		}
		if api && r.URL.Path != "/api/open" {
			key, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok || !d.knows(key) {
				refuse(w, http.StatusUnauthorized, "no_key", "Open the console from the link in the terminal.")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// handleOpen spends the code of the link for the page's key.
func (d *door) handleOpen(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&body); err != nil {
		refuse(w, http.StatusBadRequest, "bad_request", "The request is not readable.")
		return
	}
	key, ok := d.open(body.Code)
	if !ok {
		refuse(w, http.StatusUnauthorized, "code_used", "This link was used or is too old. Press Enter in the terminal for a new one.")
		return
	}
	reply(w, map[string]string{"key": key})
}

func reply(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func refuse(w http.ResponseWriter, status int, code, text string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "text": text})
}
