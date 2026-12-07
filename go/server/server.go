// SPDX-License-Identifier: MIT

// Package server serves a library over Lantern (SPEC.md): an http.Handler that an application
// mounts on its router, over a Library it implements.
//
//	lib := server.NewMemoryLibrary("/api/lantern")
//	lib.AddAppFile(lantern.App{Platform: "switch", …}, "/games/game.nsp")
//	s, err := server.New(lib, server.Options{UID: uid, Name: "Living room shelf"})
//	mux.Handle("/.well-known/lantern", s)
//	mux.Handle("/api/lantern/", s) // or: for _, p := range s.Patterns() { mux.Handle(p, s) }
//
// This version serves the family `library` (the handshake, the platforms, the apps, what a device is
// missing, and the files with ranges and their digest), the families a Library offers by implementing their
// interface (`titles`, `changes`, `sections`, `homebrew` and `cheats`: sources.go), the families `saves`, `encrypted_saves`
// and `requests` (Options.Saves, Options.EncryptedSaves, Options.Requests) and `admin` with invitations (an
// Accounts that implements AccountAdmin), `events` (Options.Events: the stream and the long poll), `peers`
// (Options.GrantKey: grants and the mirrors of an app), `sync` (Options.Sync: a SyncStore, NewMemorySync is one)
// and `deltas` (a Library that implements ChunkSource, NewMemoryLibrary with WithChunks), the rating caps that hide what a
// token's cap hides (SPEC.md § 5.6), and, with Options.Accounts, who may read it:
//
//   - without Accounts, everyone, anonymously: the scope `library` for all, no token, no pairing. A
//     request that carries a token is refused with 401, as SPEC.md § 4.2 says of a token the server
//     does not know;
//   - with Accounts, tokens (SPEC.md § 5.1) given by pairing (§ 5.2, the family `pairing`), bound to
//     the device's key and checked by their signatures (§ 5.4, the family `signatures`). The library
//     is private unless Options.Public gives `library` to anonymous callers too.
//
// TLS is the application's (SPEC.md § 2): the handler never serves Lantern in plain HTTP to a
// non-loopback address only when the application's listener does so.
package server

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// Options configure a Server. UID and Name are required.
type Options struct {
	// UID is the server's uid, a random UUID of version 4 or 7 that never changes (SPEC.md § 4.2).
	UID  string
	Name string
	// Base is the path every route lives under (default /api/lantern).
	Base string
	// Software names the application, as the handshake says it; empty is left out.
	SoftwareName, SoftwareVersion string
	// Motd is a message for people (SPEC.md § 4.2), in Language (default "en").
	Motd, Language string
	// PageLimit is the most items on a page (1 to 1000, default 500), DefaultPageSize what a request
	// without page_size gets (default 100).
	PageLimit, DefaultPageSize int
	// Secret seals cursors; empty makes a new one at each start (a cursor given before a restart is
	// then refused as one the server never gave). Keep one for cursors that survive restarts.
	Secret []byte
	// CursorLifetime is how long a cursor is good (default one hour).
	CursorLifetime time.Duration
	// Platforms fixes the handshake's list; by default, the platforms of the library's apps.
	Platforms []string
	// CORSOrigins are the origins whose pages may read the server (https://app.example.org), or "*";
	// none until named (SPEC.md § 2.5).
	CORSOrigins []string
	// HSTS sends Strict-Transport-Security on every answer, over TLS or not (behind a proxy that
	// ends it); an answer over TLS always carries it. HSTSMaxAge is its max-age in seconds (default
	// 31536000, six months at least).
	HSTS       bool
	HSTSMaxAge int
	// OnError is told of what fails in the server (a Library's error), before it answers 500.
	OnError func(r *http.Request, err error)
	// Now is the clock (default time.Now), for the cursors and the signatures.
	Now func() time.Time

	// Accounts is where the server keeps its accounts and devices. With it the server issues tokens by
	// pairing and checks them and their signatures; without it, it takes no token (SPEC.md § 5).
	Accounts Accounts
	// Public gives the scope `library` to callers without a token too (SPEC.md § 5.1), when Accounts
	// is set; without Accounts the library is always public.
	Public bool
	// BoundOnly refuses to issue tokens that no device key binds, and to take those it issued before
	// (`key_required`, `signature_required`: SPEC.md § 5.4). `auth.bearer_only` says so.
	BoundOnly bool
	// Skew is how many seconds a signature's `created` may differ from the server's clock: 60 to 900,
	// default 300 (`auth.skew`).
	Skew int
	// Verify is the server's approval page (SPEC.md § 5.2): a path on its origin (the default, /pair)
	// or an absolute URL. The server answers a path itself with a page that shows the code and the
	// fingerprint and approves nothing; Approval replaces it.
	Verify string
	// Approval is the application's own approval page, served at Verify when that is a path. It signs
	// the user in, shows the device, its scopes and the fingerprint, and approves through
	// Server.Pairing (L-5.2-2, L-5.2-11).
	Approval http.Handler
	// SPKI is the SHA-256 of the server's public key, its DER SubjectPublicKeyInfo, in hex (SPEC.md
	// § 5.3): the approval page shows its short form. Empty for a server in plain HTTP on loopback.
	SPKI string
	// PairInterval is the seconds between a device's polls (1 to 60, default 5), PairExpires how long
	// a code lives (1 to 600 seconds, default 600) and TokenLifetime how long a token lives (zero:
	// for ever).
	PairInterval, PairExpires int
	TokenLifetime             time.Duration
	// Scheme is the scheme of the origin when TLS ends before the server ("https"), for the
	// addresses a signature covers and the approval page's; by default https over TLS, else http.
	Scheme string
	// ClientAddr names the address a request's limits (pairing) count against; by default its peer's.
	ClientAddr func(*http.Request) string
	// CheatWrites lets a token with the scope `cheats.write` write cheat sets (SPEC.md § 10), when the Library
	// implements CheatWriter; without it, POST, PUT and DELETE answer 405.
	CheatWrites bool

	// Saves is where the server keeps save backups (SPEC.md § 9), which it offers, with the scope `saves`, when
	// Accounts is set; SaveLimits are theirs, announced in the handshake. EncryptedSaves keeps backups encrypted on
	// the device too, as they come (§ 9.4), and offers `encrypted_saves`.
	Saves          SaveStore
	SaveLimits     SaveLimits
	EncryptedSaves bool
	// Requests is where the server keeps its accounts' requests for games (SPEC.md § 11), offered with the scope
	// `requests` when Accounts is set.
	Requests RequestStore

	// Events offers the family `events` (SPEC.md § 18): what changed, pushed on a stream at <base>/v1/events and read by
	// long polling (`changes?wait=`), to the callers that may see it. The server tells of a library that implements
	// ChangeSource (MemoryLibrary does), of the requests, save backups and sync data it keeps and of the pairings that
	// wait; Server.LibraryChanged tells it of any other change, and Server.Shutdown ends the streams. Events are kept in
	// memory, in this process.
	Events *EventOptions
	// GrantKey offers `peers` (SPEC.md § 19): the Ed25519 key that signs grants (ed25519.NewKeyFromSeed), for grants
	// alone; its public key is the handshake's `peers.key`. GrantLifetime is how long a grant lives, 1 to 900 seconds
	// (default 300).
	GrantKey      ed25519.PrivateKey
	GrantLifetime int
	// Sync is where the server keeps its accounts' sync data (SPEC.md § 20), offered with the scopes `sync.read` and
	// `sync.write` when Accounts is set.
	Sync SyncStore
}

const hstsMin = 15552000

var originForm = regexpOrigin()

// Server is the http.Handler of a Lantern library.
type Server struct {
	lib      Library
	uid      string
	name     string
	base     string
	software [2]string
	motd     string
	language string
	limit    int
	size     int
	fixed    []string
	cursors  *cursors
	origins  map[string]bool
	hsts     bool
	hstsAge  int
	onError  func(*http.Request, error)
	now      func() time.Time

	accounts     Accounts
	public       bool
	boundOnly    bool
	skew         time.Duration
	verify       string
	approvalPath string
	approval     http.Handler
	fingerprint  string
	schemeName   string
	addrOf       func(*http.Request) string
	desk         *PairingDesk
	nonces       *nonces
	pairLimit    *limiter
	attempts     *limiter
	cheatWrites  bool
	cheatsMu     sync.Mutex // serializes the writes of cheat sets
	spki         string     // the server's key, whole, for invitations' links (SPEC.md § 5.5)

	saves      SaveStore
	saveLimits SaveLimits
	encrypted  bool
	savesMu    sync.Mutex // serializes what the saves' store keeps
	requests   RequestStore
	requestsMu sync.Mutex

	events        *hub
	grantKey      ed25519.PrivateKey
	grantLifetime int
	sync          SyncStore
}

// New is a server over lib.
func New(lib Library, opts Options) (*Server, error) {
	if lib == nil {
		return nil, errors.New("lantern: a server needs a library")
	}
	if !lantern.IsValidUID(opts.UID) {
		return nil, errors.New("lantern: uid is a random UUID of version 4 or 7 in lower case (SPEC.md § 4.2), never one from a hardware address")
	}
	if opts.Name == "" {
		return nil, errors.New("lantern: a server needs a name")
	}
	s := &Server{lib: lib, uid: opts.UID, name: lantern.Clip(opts.Name, lantern.MaxName), base: opts.Base, motd: opts.Motd,
		language: opts.Language, limit: opts.PageLimit, size: opts.DefaultPageSize, hsts: opts.HSTS, hstsAge: opts.HSTSMaxAge,
		onError: opts.OnError, software: [2]string{opts.SoftwareName, opts.SoftwareVersion}}
	if s.base == "" {
		s.base = "/api/lantern"
	}
	if !strings.HasPrefix(s.base, "/") || strings.HasSuffix(s.base, "/") {
		return nil, errors.New("lantern: base is a path such as /api/lantern")
	}
	if s.limit == 0 {
		s.limit = 500
	}
	if s.limit < 1 || s.limit > lantern.MaxPageItems {
		return nil, fmt.Errorf("lantern: PageLimit is 1 to %d (SPEC.md § 13)", lantern.MaxPageItems)
	}
	if s.size == 0 {
		s.size = 100
	}
	if s.size < 1 {
		return nil, errors.New("lantern: DefaultPageSize is a positive integer")
	}
	if s.hstsAge == 0 {
		s.hstsAge = 31536000
	}
	if s.hstsAge < hstsMin {
		return nil, errors.New("lantern: HSTSMaxAge is 15552000 seconds (six months) or more (SPEC.md § 2, L-2-11)")
	}
	if s.language == "" {
		s.language = "en"
	}
	for _, p := range opts.Platforms {
		if !lantern.IsPlatform(p) {
			return nil, fmt.Errorf("lantern: %q is not a platform's name", p)
		}
	}
	if opts.Platforms != nil {
		s.fixed = slices.Sorted(slices.Values(slices.Compact(slices.Sorted(slices.Values(opts.Platforms)))))
	}
	s.origins = map[string]bool{}
	for _, o := range opts.CORSOrigins {
		if o != "*" && !originForm.MatchString(o) {
			return nil, fmt.Errorf("lantern: CORSOrigins: %q is not an origin (https://app.example.org) or *", o)
		}
		s.origins[o] = true
	}
	lifetime := opts.CursorLifetime
	if lifetime == 0 {
		lifetime = time.Hour
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	s.cursors = &cursors{sealer: newSealer(opts.Secret), lifetime: lifetime, now: now}
	s.cheatWrites = opts.CheatWrites
	s.now = now
	if err := s.setupAccounts(opts); err != nil {
		return nil, err
	}
	if opts.Saves != nil || opts.EncryptedSaves || opts.Requests != nil {
		if opts.Accounts == nil {
			return nil, errors.New("lantern: save backups and requests belong to an account: they need Options.Accounts")
		}
		if opts.EncryptedSaves && opts.Saves == nil {
			return nil, errors.New("lantern: EncryptedSaves needs Options.Saves")
		}
	}
	if opts.Saves != nil {
		limits, err := opts.SaveLimits.withDefaults()
		if err != nil {
			return nil, err
		}
		s.saves, s.saveLimits, s.encrypted = opts.Saves, limits, opts.EncryptedSaves
	}
	s.requests = opts.Requests
	if opts.Sync != nil {
		if opts.Accounts == nil {
			return nil, errors.New("lantern: sync data belongs to an account: it needs Options.Accounts")
		}
		s.sync = opts.Sync
	}
	if err := s.setupPeers(opts); err != nil {
		return nil, err
	}
	if opts.Events != nil {
		eventOpts, err := opts.Events.withDefaults()
		if err != nil {
			return nil, err
		}
		s.events = newHub(eventOpts)
		if source, ok := lib.(ChangeSource); ok {
			source.OnChange(func(position int64, changes []LibraryChange) {
				// the library's lock is held: only its journal's epoch is read, which takes none
				epoch := ""
				if journaled, ok := lib.(Journaled); ok {
					if j := journaled.Journal(); j != nil {
						epoch = j.Epoch()
					}
				}
				s.libraryChangedAt(epoch, position, changes)
			})
		}
	}
	return s, nil
}

// UID is the server's uid.
func (s *Server) UID() string { return s.uid }

// Name is the server's name.
func (s *Server) Name() string { return s.name }

// Base is the path the routes live under.
func (s *Server) Base() string { return s.base }

// Patterns are the patterns of net/http's ServeMux (and of any router that takes a prefix) the
// server answers: the handshake at the root of the origin, everything under its base, and its approval
// page when it has one at a path of its own.
func (s *Server) Patterns() []string {
	patterns := []string{"/.well-known/lantern", s.base + "/"}
	if s.approvalPath != "" {
		patterns = append(patterns, s.approvalPath)
	}
	return patterns
}

// Owns reports whether path is one of the server's: the handshake, or below its base.
func (s *Server) Owns(path string) bool {
	return path == "/.well-known/lantern" || path == s.base+"/v1" || strings.HasPrefix(path, s.base+"/") ||
		(s.approvalPath != "" && path == s.approvalPath)
}

type route struct {
	family  string
	pattern []string
	methods []string
	handler func(*Server, http.ResponseWriter, *http.Request) *Problem
}

// longPoll is whether the request is a long poll (SPEC.md § 18.3): `changes` with a `wait`, of a server with events.
func longPoll(s *Server, r *http.Request) bool {
	_, asked := r.URL.Query()["wait"]
	return asked && s.events != nil
}

// applies is whether a route is for this request: `changes` with a `wait` is a long poll, a route of the family events,
// and `changes` without is the family changes' own.
func (rt route) applies(s *Server, r *http.Request) bool {
	if len(rt.pattern) == 1 && rt.pattern[0] == "changes" {
		return (rt.family == "events") == longPoll(s, r)
	}
	return true
}

var routes = []route{
	{"library", []string{"apps"}, []string{"GET", "HEAD"}, (*Server).handleApps},
	{"library", []string{"apps", "missing"}, []string{"POST"}, (*Server).handleMissing},
	{"library", []string{"files", "{}"}, []string{"GET", "HEAD"}, (*Server).handleFile},
	{"changes", []string{"changes"}, []string{"GET", "HEAD"}, (*Server).handleChanges},
	{"events", []string{"changes"}, []string{"GET", "HEAD"}, (*Server).handleLongPoll},
	{"events", []string{"events"}, []string{"GET"}, (*Server).handleEvents},
	{"peers", []string{"grants", "sha256", "{}"}, []string{"GET", "HEAD"}, (*Server).handleGrant},
	{"deltas", []string{"chunks", "sha256", "{}"}, []string{"GET", "HEAD"}, (*Server).handleChunkIndex},
	{"sync", []string{"sync"}, []string{"GET", "HEAD"}, (*Server).handleSyncOverview},
	{"sync.write", []string{"sync"}, []string{"DELETE"}, (*Server).handleSyncErase},
	{"sync", []string{"sync", "{}"}, []string{"GET", "HEAD"}, (*Server).handleSyncRead},
	{"sync.write", []string{"sync", "{}"}, []string{"PATCH", "DELETE"}, (*Server).handleSyncWriteOrErase},
	{"sections", []string{"sections"}, []string{"GET", "HEAD"}, (*Server).handleSections},
	{"titles", []string{"titles"}, []string{"GET", "HEAD"}, (*Server).handleTitles},
	{"titles", []string{"titles", "changes"}, []string{"GET", "HEAD"}, (*Server).handleTitleChanges},
	{"titles", []string{"titles", "{}"}, []string{"GET", "HEAD"}, (*Server).handleTitle},
	{"titles", []string{"media", "{}"}, []string{"GET", "HEAD"}, (*Server).handleMedia},
	{"homebrew", []string{"homebrew"}, []string{"GET", "HEAD"}, (*Server).handleHomebrewList},
	{"homebrew", []string{"homebrew", "updates"}, []string{"POST"}, (*Server).handleHomebrewUpdates},
	{"homebrew", []string{"homebrew", "{}"}, []string{"GET", "HEAD"}, (*Server).handleHomebrewEntry},
	{"cheats", []string{"cheats"}, []string{"GET", "HEAD"}, (*Server).handleCheats},
	{"cheats.write", []string{"cheats"}, []string{"POST"}, (*Server).handleCheatPost},
	{"cheats", []string{"cheats", "{}"}, []string{"GET", "HEAD"}, (*Server).handleCheatText},
	{"cheats.write", []string{"cheats", "{}"}, []string{"PUT", "DELETE"}, (*Server).handleCheatWrite},
	{"saves", []string{"saves"}, []string{"GET", "HEAD"}, (*Server).handleSaves},
	{"saves", []string{"saves", "{}"}, []string{"POST"}, (*Server).handleSavePost},
	{"saves", []string{"saves", "{}", "uploads"}, []string{"POST"}, (*Server).handleUploadOpen},
	{"saves", []string{"saves", "{}", "{}"}, []string{"GET", "HEAD", "DELETE"}, (*Server).handleSaveOne},
	{"saves", []string{"uploads", "{}"}, []string{"HEAD", "PATCH", "DELETE"}, (*Server).handleUpload},
	{"requests", []string{"requests"}, []string{"GET", "HEAD", "POST"}, (*Server).handleRequests},
	{"requests", []string{"requests", "{}"}, []string{"DELETE"}, (*Server).handleRequestDelete},
	{"admin", []string{"admin", "users"}, []string{"GET", "HEAD", "POST"}, (*Server).handleAdminUsers},
	{"admin", []string{"admin", "users", "{}"}, []string{"PATCH", "DELETE"}, (*Server).handleAdminUser},
	{"admin", []string{"admin", "devices"}, []string{"GET", "HEAD"}, (*Server).handleAdminDevices},
	{"admin", []string{"admin", "devices", "{}"}, []string{"DELETE"}, (*Server).handleAdminDevice},
	{"admin", []string{"admin", "pairings"}, []string{"GET", "HEAD"}, (*Server).handleAdminPairings},
	{"admin", []string{"admin", "pairings", "{}"}, []string{"POST"}, (*Server).handleAdminPairing},
	{"admin", []string{"admin", "invitations"}, []string{"GET", "HEAD", "POST"}, (*Server).handleAdminInvitations},
	{"admin", []string{"admin", "invitations", "{}"}, []string{"DELETE"}, (*Server).handleAdminInvitation},
	{"admin.requests", []string{"admin", "requests"}, []string{"GET", "HEAD"}, (*Server).handleAdminRequests},
	{"admin.requests", []string{"admin", "requests", "{}"}, []string{"POST"}, (*Server).handleAdminRequest},
	{"pairing", []string{"pairing"}, []string{"POST"}, (*Server).handlePairStart},
	{"pairing", []string{"pairing", "{}"}, []string{"GET"}, (*Server).handlePairPoll},
}

// callerKey holds who calls in the request's context, for the handlers that hide what a rating cap hides.
type callerKey struct{}

func callerOf(r *http.Request) *caller {
	c, _ := r.Context().Value(callerKey{}).(*caller)
	if c == nil {
		return &caller{state: "anonymous"}
	}
	return c
}

// argKey holds the route's arguments (a file's id, a pairing's poll address, a title and a save) in the
// request's context.
type argKey struct{}

func argsOf(r *http.Request) []string {
	args, _ := r.Context().Value(argKey{}).([]string)
	return args
}

// ServeHTTP implements http.Handler: it never panics (a failure of the server answers 500
// `internal`, SPEC.md § 12).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rw := &responseWriter{ResponseWriter: w, s: s, r: r}
	defer func() {
		if v := recover(); v != nil {
			if v == http.ErrAbortHandler { //nolint:errorlint // net/http itself compares the panic value by identity
				panic(v)
			}
			s.failed(r, fmt.Errorf("panic: %v", v))
			if !rw.wrote {
				s.writeProblem(rw, r, NewProblem(500, "internal", "The server failed; try again later."))
			}
		}
	}()
	if r.Method == http.MethodOptions && s.corsRoute(r.URL.Path) {
		s.preflight(rw, r)
		return
	}
	if p := s.route(rw, r); p != nil {
		s.writeProblem(rw, r, p)
	}
}

func (s *Server) failed(r *http.Request, err error) {
	if s.onError != nil {
		s.onError(r, err)
	}
}

// fail is the Problem that answers err: a Library's own Problem, or a 500 for any other error.
func (s *Server) fail(r *http.Request, err error) *Problem {
	var p *Problem
	if errors.As(err, &p) {
		return p
	}
	s.failed(r, err)
	return NewProblem(500, "internal", "The server failed; try again later.")
}

func (s *Server) route(w http.ResponseWriter, r *http.Request) *Problem {
	escaped := r.URL.EscapedPath()
	if s.approvalPath != "" && r.URL.Path == s.approvalPath {
		if s.approval != nil {
			s.approval.ServeHTTP(w, r)
			return nil
		}
		return s.approvalPage(w, r)
	}
	if escaped == "/.well-known/lantern" || escaped == s.base+"/v1" || escaped == s.base+"/v1/" {
		acct, p := s.account(r)
		if p != nil {
			return p
		}
		if p := s.checkSignature(r, acct); p != nil {
			return p
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			return methodNotAllowed([]string{"GET", "HEAD"})
		}
		if _, p := query(r); p != nil {
			return p
		}
		return s.handleHandshake(w, r, acct)
	}
	prefix := s.base + "/v1/"
	if !strings.HasPrefix(escaped, prefix) {
		return NotFound("No such route on this server.")
	}
	segments := strings.Split(escaped[len(prefix):], "/")
	for i, seg := range segments {
		unescaped, err := url.PathUnescape(seg)
		if err != nil {
			return NotFound("No such route on this server.")
		}
		segments[i] = unescaped
	}
	type candidate struct {
		route
		args []string
	}
	var matched []candidate
	for _, rt := range routes {
		if len(rt.pattern) != len(segments) {
			continue
		}
		ok, found := true, []string(nil)
		for i, p := range rt.pattern {
			switch {
			case p == "{}" && segments[i] != "":
				found = append(found, segments[i])
			case p != segments[i]:
				ok = false
			}
		}
		if ok && rt.applies(s, r) {
			matched = append(matched, candidate{rt, found})
		}
	}
	var offered []candidate // those of a family the server has: a route not offered is as good as none
	for _, m := range matched {
		if s.offered(m.family) {
			offered = append(offered, m)
		}
	}
	if len(matched) == 0 {
		return NotFound("No such route on this server.")
	}
	// A literal segment beats a wildcard one: GET /homebrew/updates is the POST route's (405), not an entry named
	// "updates" (404).
	literal := func(c candidate) (n int) {
		for _, p := range c.pattern {
			if p != "{}" {
				n++
			}
		}
		return n
	}
	best := 0
	for _, m := range offered {
		best = max(best, literal(m))
	}
	offered = slices.DeleteFunc(offered, func(c candidate) bool { return literal(c) != best })
	if len(offered) == 0 {
		return NotFound("This server does not offer it.")
	}
	acct, p := s.account(r)
	if p != nil {
		return p
	}
	if p := s.checkSignature(r, acct); p != nil {
		return p
	}
	// A method of a family the server does not offer (writing cheat sets) is one the route does not take.
	var rt route
	var args []string
	var allowed []string
	for _, m := range offered {
		for _, method := range m.methods {
			if !slices.Contains(allowed, method) {
				allowed = append(allowed, method)
			}
		}
		if rt.handler == nil && slices.Contains(m.methods, r.Method) {
			rt, args = m.route, m.args
		}
	}
	if rt.handler == nil {
		return methodNotAllowed(allowed)
	}
	if p := s.allow(acct, rt.family); p != nil {
		return p
	}
	r = r.WithContext(context.WithValue(r.Context(), callerKey{}, acct))
	if len(args) > 0 {
		r = r.WithContext(context.WithValue(r.Context(), argKey{}, args))
	}
	return rt.handler(s, w, r)
}
