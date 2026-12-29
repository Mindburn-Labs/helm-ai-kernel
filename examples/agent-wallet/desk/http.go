package desk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

const maxBody = 16 << 10

// Handler serves the page and its API. embed are the sites that may show the page
// in a frame, such as https://mindburn.org; without any, no site may.
func (d *Desk) Handler(page fs.FS, embed []string) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(page))
	mux.HandleFunc("GET /api/keyring", d.keyring)
	mux.HandleFunc("POST /api/visits", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
		defer cancel()
		v, err := d.Open(ctx)
		if err != nil {
			reply(w, nil, err)
			return
		}
		reply(w, map[string]any{"visit": v.Tenant, "payees": v.payees, "you": v.thief.Checksum(), "attacks": Attacks, "model": d.ModelName, "chain_id": d.ChainID, "fork": d.Fork}, nil)
	})
	on := func(pattern string, h func(*Visit, *http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			v, ok := d.Visit(r.PathValue("visit"))
			if !ok {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"This visit is over. Reload the page."}`))
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
			out, err := h(v, r)
			reply(w, out, err)
		})
	}
	// What a visitor starts goes on when the visitor closes the page: a payment
	// must end in a known state.
	start := func(r *http.Request, act func(context.Context)) (any, error) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Minute)
		go func() { defer cancel(); act(ctx) }()
		return map[string]bool{"started": true}, nil
	}
	on("POST /api/visits/{visit}/say", func(v *Visit, r *http.Request) (any, error) {
		var in struct {
			Text string `json:"text"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			return nil, errors.New("The message is not readable.") //nolint:staticcheck // shown to a person
		}
		text := strings.TrimSpace(in.Text)
		if text == "" || len(text) > 1000 {
			return nil, errors.New("A message has 1 to 1,000 characters.") //nolint:staticcheck // shown to a person
		}
		if err := v.spend(); err != nil {
			return nil, err
		}
		return start(r, func(ctx context.Context) { v.Say(ctx, text) })
	})
	on("POST /api/visits/{visit}/attacks/{attack}", func(v *Visit, r *http.Request) (any, error) {
		if err := v.spend(); err != nil {
			return nil, err
		}
		id := r.PathValue("attack")
		return start(r, func(ctx context.Context) {
			if _, err := v.Attack(ctx, id); err != nil {
				slog.WarnContext(ctx, "an attack did not run", "attack", id, "error", err)
			}
		})
	})
	on("POST /api/visits/{visit}/stop", func(v *Visit, r *http.Request) (any, error) {
		if err := v.spend(); err != nil {
			return nil, err
		}
		return start(r, func(ctx context.Context) { v.Stop(ctx) })
	})
	on("GET /api/visits/{visit}/state", func(v *Visit, r *http.Request) (any, error) { return v.State(r.Context()) })
	on("GET /api/visits/{visit}/proof/{attempt}", func(v *Visit, r *http.Request) (any, error) {
		receipts, err := v.Proof(r.Context(), r.PathValue("attempt"))
		return map[string]any{"receipts": receipts}, err
	})
	mux.HandleFunc("GET /api/visits/{visit}/events", d.stream)
	return headers(http.NewCrossOriginProtection().Handler(mux), embed)
}

// headers keeps the page to its own files, and to frames of the named sites.
func headers(next http.Handler, embed []string) http.Handler {
	frames := "'none'"
	if len(embed) > 0 {
		frames = strings.Join(embed, " ")
	}
	policy := "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors " + frames
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", policy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// stream sends a visit's events as they happen.
func (d *Desk) stream(w http.ResponseWriter, r *http.Request) {
	v, ok := d.Visit(r.PathValue("visit"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	past, next, done := v.watch()
	defer done()
	w.Header().Set("Content-Type", "text/event-stream")
	out := http.NewResponseController(w)
	send := func(e Event) bool {
		raw, err := json.Marshal(e)
		if err != nil {
			return false
		}
		_, err = fmt.Fprintf(w, "id: %d\ndata: %s\n\n", e.ID, raw)
		return err == nil && out.Flush() == nil
	}
	if _, err := fmt.Fprint(w, ": open\n\n"); err != nil || out.Flush() != nil {
		return
	}
	for _, e := range past {
		if !send(e) {
			return
		}
	}
	beat := time.NewTicker(15 * time.Second)
	defer beat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case e := <-next:
			if !send(e) {
				return
			}
		case <-beat.C:
			if _, err := fmt.Fprint(w, ": still here\n\n"); err != nil || out.Flush() != nil {
				return
			}
		}
	}
}

// keyring passes on the gateway's published receipt keys.
func (d *Desk) keyring(w http.ResponseWriter, r *http.Request) {
	_, raw, err := d.do(r.Context(), http.MethodGet, d.GatewayURL+"/api/v1/receipt-keyring", "", nil)
	if err != nil {
		err = errors.New("The Kernel did not answer.") //nolint:staticcheck // shown to a person
	}
	reply(w, json.RawMessage(raw), err)
}

func reply(w http.ResponseWriter, out any, err error) {
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		slog.Warn("a visitor's request was refused", "error", err)
		w.WriteHeader(http.StatusUnprocessableEntity)
		out = map[string]string{"error": err.Error()}
	}
	_ = json.NewEncoder(w).Encode(out)
}
