package localconsole

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"io"
	"net"
	"net/http"
	"path"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Options say what the console reads. Everything else it takes from there.
type Options struct {
	Locate  Locate
	Routed  func(client, tool string) bool // whether the client asks the hook about the tool
	Clients func() []Client                // the clients on this computer, which can take a second
	Claude  string                         // Claude Code's own directory
	Codex   string                         // Codex's own directory
	Rules   Rules                          // nil shows the record without the rules
	Version string
	Now     func() time.Time // nil means time.Now
}

// Client is a coding agent on this computer and whether the Kernel sees it.
type Client struct {
	Name   string `json:"name"`
	ID     string `json:"id"`
	Found  bool   `json:"found"`
	Hooked bool   `json:"hooked"`
	Repair string `json:"repair,omitzero"` // what is wrong with an installed hook
	// Project is the one project whose calls it sends; empty when it sends those
	// of every project.
	Project string `json:"project,omitzero"`
}

// Server is one running console.
type Server struct {
	opts     Options
	listener net.Listener
	door     *door
	feed     *feed
	trials   trials
	clients  atomic.Pointer[[]Client]
	answers  sync.Mutex // held while one answer of the person is taken
}

//go:embed assets
var assets embed.FS

var assetTypes = map[string]string{
	".html":  "text/html; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".svg":   "image/svg+xml",
	".woff2": "font/woff2",
}

// Listen takes a loopback port: port, or any free one when it is taken.
func Listen(opts Options, port int) (*Server, error) {
	s := newServer(opts)
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil && port != 0 {
		listener, err = net.Listen("tcp4", "127.0.0.1:0")
	}
	if err != nil {
		return nil, err
	}
	door, err := newDoor(listener.Addr(), s.opts.Now)
	if err != nil {
		_ = listener.Close()
		return nil, err
	}
	s.listener, s.door = listener, door
	return s, nil
}

func newServer(opts Options) *Server {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	feed := newFeed(opts.Locate, newHistory(opts.Claude, opts.Codex, opts.Now), opts.Routed, opts.Now)
	if opts.Rules != nil {
		feed.waiting, feed.habits = opts.Rules.Waiting, &habits{rules: opts.Rules}
	}
	return &Server{opts: opts, feed: feed}
}

// Link is an address that opens the console once.
func (s *Server) Link() string {
	return "http://" + s.listener.Addr().String() + "/#" + s.door.newCode()
}

// Serve answers until ctx ends.
func (s *Server) Serve(ctx context.Context) error {
	server := &http.Server{
		Handler:           s.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      2 * actsWait,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 << 10,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	go s.feed.run(ctx)
	go s.watchClients(ctx)
	if s.opts.Rules != nil {
		go s.notice(ctx)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- server.Serve(s.listener) }()
	select {
	case err := <-stopped:
		return err
	case <-ctx.Done():
	}
	closing, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := server.Shutdown(closing); err != nil {
		_ = server.Close()
	}
	if err := <-stopped; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (s *Server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", serveAsset("index.html"))
	mux.HandleFunc("GET /assets/{name}", func(w http.ResponseWriter, r *http.Request) {
		serveAsset(r.PathValue("name"))(w, r)
	})
	mux.HandleFunc("POST /api/open", s.door.handleOpen)
	mux.HandleFunc("GET /api/state", s.handleState)
	mux.HandleFunc("GET /api/acts", s.handleActs)
	mux.HandleFunc("GET /api/acts/{epoch}/{id}", s.handleProof)
	if s.opts.Rules != nil {
		mux.HandleFunc("POST /api/acts/answer", s.handleAnswer)
		mux.HandleFunc("GET /api/rules", s.handleRules)
		mux.HandleFunc("POST /api/rules/draft", s.handleDraft)
		mux.HandleFunc("POST /api/rules/try", s.handleTry)
		mux.HandleFunc("POST /api/rules/stop-asking", s.handleStopAsking)
		mux.HandleFunc("POST /api/rules/on", s.handleTurnOn)
		mux.HandleFunc("POST /api/rules/off", s.handleTurnOff)
		mux.HandleFunc("POST /api/rules/last", s.handleTurnLastOn)
		mux.HandleFunc("GET /api/models", s.handleModels)
		mux.HandleFunc("POST /api/models/list", s.handleModelList)
	}
	return s.door.guard(mux)
}

func serveAsset(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		kind := assetTypes[path.Ext(name)]
		data, err := assets.ReadFile("assets/" + name)
		if err != nil || kind == "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", kind)
		_, _ = io.Copy(w, bytes.NewReader(data))
	}
}

// A person who has just connected an agent looks at the page that waits for its
// first call, so it is asked more often until there is one.
const (
	clientsEvery = 15 * time.Second
	clientsSoon  = 2 * time.Second
)

func (s *Server) watchClients(ctx context.Context) {
	if s.opts.Clients == nil {
		return
	}
	for {
		clients := s.opts.Clients()
		s.clients.Store(&clients)
		wait := clientsEvery
		if s.feed.empty() {
			wait = clientsSoon
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (s *Server) handleState(w http.ResponseWriter, _ *http.Request) {
	state := struct {
		Version string   `json:"version"`
		Clients []Client `json:"clients"` // null until they were looked for
		Rules   bool     `json:"rules"`   // whether there is a page for them
		Lost    bool     `json:"lost"`    // whether the hook cannot trust the rules and refuses every call
	}{Version: s.opts.Version, Rules: s.opts.Rules != nil}
	if state.Rules {
		_, _, err := s.opts.Rules.On()
		state.Lost = err != nil
	}
	if clients := s.clients.Load(); clients != nil {
		state.Clients = *clients
	}
	reply(w, state)
}

// actsWait is how long a request for news stays open when there is none.
const actsWait = 25 * time.Second

func (s *Server) handleActs(w http.ResponseWriter, r *http.Request) {
	epoch, err := strconv.ParseInt(r.FormValue("epoch"), 10, 64)
	if err != nil {
		epoch = 0
	}
	rev, err := strconv.ParseUint(r.FormValue("rev"), 10, 64)
	if err != nil {
		rev = 0
	}
	if s.opts.Rules != nil {
		s.opts.Rules.Watched()
	}
	batch, changed := s.feed.since(epoch, rev)
	if r.FormValue("wait") != "" && batch.Epoch == epoch && batch.Rev == rev {
		timer := time.NewTimer(actsWait)
		defer timer.Stop()
		select {
		case <-changed:
			batch, _ = s.feed.since(epoch, rev)
		case <-timer.C:
		case <-r.Context().Done():
			return
		}
	}
	reply(w, batch)
}

func (s *Server) handleProof(w http.ResponseWriter, r *http.Request) {
	epoch, epochErr := strconv.ParseInt(r.PathValue("epoch"), 10, 64)
	id, idErr := strconv.Atoi(r.PathValue("id"))
	if errors.Join(epochErr, idErr) != nil {
		refuse(w, http.StatusBadRequest, "bad_request", "The request is not readable.")
		return
	}
	proof, ok := s.feed.prove(epoch, id)
	if !ok {
		refuse(w, http.StatusNotFound, "not_found", "This action is not on record any more.")
		return
	}
	if s.opts.Rules != nil {
		for _, rule := range s.opts.Rules.Named(proof.Rules) {
			proof.Decided = append(proof.Decided, ShownRule{rule, rule.Meaning()})
		}
		proof.Computed = s.cannotTell(epoch, id, proof.Decided)
		if before, _, ok := s.before(epoch, id); ok {
			proof.Before = &before
		}
	}
	reply(w, proof)
}
