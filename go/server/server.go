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
// This version serves the library anonymously (the family `library`: the handshake, the platforms,
// the apps, what a device is missing, and the files with ranges and their digest): the scope
// `library` for everyone, no token, no pairing. A request that carries a token is refused with 401,
// as SPEC.md § 4.2 says of a token the server does not know. TLS is the application's (SPEC.md § 2):
// the handler never serves Lantern in plain HTTP to a non-loopback address only when the
// application's listener does so.
package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	lantern "github.com/JigSawFr/lantern-sdk/go"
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
	// Now is the clock (default time.Now), for the cursors.
	Now func() time.Time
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
	return s, nil
}

// UID is the server's uid.
func (s *Server) UID() string { return s.uid }

// Name is the server's name.
func (s *Server) Name() string { return s.name }

// Base is the path the routes live under.
func (s *Server) Base() string { return s.base }

// Patterns are the patterns of net/http's ServeMux (and of any router that takes a prefix) the
// server answers: the handshake at the root of the origin, and everything under its base.
func (s *Server) Patterns() []string { return []string{"/.well-known/lantern", s.base + "/"} }

// Owns reports whether path is one of the server's: the handshake, or below its base.
func (s *Server) Owns(path string) bool {
	return path == "/.well-known/lantern" || path == s.base+"/v1" || strings.HasPrefix(path, s.base+"/")
}

type route struct {
	pattern []string
	methods []string
	handler func(*Server, http.ResponseWriter, *http.Request) *Problem
}

var routes = []route{
	{[]string{"apps"}, []string{"GET", "HEAD"}, (*Server).handleApps},
	{[]string{"apps", "missing"}, []string{"POST"}, (*Server).handleMissing},
	{[]string{"files", "{}"}, []string{"GET", "HEAD"}, (*Server).handleFile},
}

type fileIDKey struct{}

// ServeHTTP implements http.Handler: it never panics (a failure of the server answers 500
// `internal`, SPEC.md § 12).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rw := &responseWriter{ResponseWriter: w, s: s, r: r}
	defer func() {
		if v := recover(); v != nil {
			if v == http.ErrAbortHandler {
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
	if escaped == "/.well-known/lantern" || escaped == s.base+"/v1" || escaped == s.base+"/v1/" {
		if p := s.caller(r); p != nil {
			return p
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			return methodNotAllowed([]string{"GET", "HEAD"})
		}
		if _, p := query(r); p != nil {
			return p
		}
		return s.handleHandshake(w, r)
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
	var matched []route
	var args []string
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
		if ok {
			matched, args = append(matched, rt), found
			break
		}
	}
	if len(matched) == 0 {
		return NotFound("No such route on this server.")
	}
	if p := s.caller(r); p != nil {
		return p
	}
	rt := matched[0]
	if !slices.Contains(rt.methods, r.Method) {
		return methodNotAllowed(rt.methods)
	}
	if len(args) > 0 {
		r = r.WithContext(context.WithValue(r.Context(), fileIDKey{}, args[0]))
	}
	return rt.handler(s, w, r)
}

// caller checks who calls (SPEC.md § 5.1). This server takes no token: it answers whoever calls, as
// the account `anonymous`, and refuses a call that carries one as it does a token it does not know
// (401 with the Bearer challenge, never one of Basic), the handshake's included (L-4.2-6).
func (s *Server) caller(r *http.Request) *Problem {
	header := r.Header.Get("Authorization")
	if header == "" {
		return nil
	}
	scheme, value, _ := strings.Cut(strings.TrimSpace(header), " ")
	if !strings.EqualFold(scheme, "bearer") || strings.TrimSpace(value) == "" {
		return unauthorized("This server takes no token: Authorization: Bearer <token> is the only scheme, and none is needed here.", false)
	}
	return unauthorized("Unknown, revoked or expired token.", true)
}
