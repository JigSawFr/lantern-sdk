// SPDX-License-Identifier: MIT

package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// ProblemLanguage is the language of the server's own texts, the titles and details of errors
// (SPEC.md § 2.2): English.
const ProblemLanguage = "en"

const problemType = "https://lantern.boreale.dev/errors/"

var titles = map[int]string{
	400: "Bad request", 401: "Unauthorized", 403: "Forbidden", 404: "Not found",
	405: "Method not allowed", 409: "Conflict", 410: "Gone", 413: "Too large",
	416: "Range not satisfiable", 422: "Unprocessable", 429: "Slow down",
	500: "Internal error", 503: "Unavailable",
}

// Problem is an error a handler or a Library answers with (SPEC.md § 12): application/problem+json
// with its Status and its Code, one the table of § 12 gives for that status. A Library returns one
// to say 404, 410 or 503; any other error it returns is a 500 `internal`.
type Problem struct {
	Status int
	Code   string
	Title  string
	Detail string
	// Header is added to the response (Retry-After, Allow, WWW-Authenticate, Content-Range).
	Header http.Header
}

// NewProblem is an error with status and code, and detail for people.
func NewProblem(status int, code, detail string) *Problem {
	return &Problem{Status: status, Code: code, Title: titles[status], Detail: detail}
}

// Error implements error.
func (p *Problem) Error() string {
	s := strconv.Itoa(p.Status) + " " + p.Code
	if p.Detail != "" {
		s += ": " + p.Detail
	}
	return s
}

// Document is the problem document (SPEC.md § 12).
func (p *Problem) Document() lantern.Problem {
	title := p.Title
	if title == "" {
		title = titles[p.Status]
	}
	kind := problemType + strings.ReplaceAll(p.Code, "_", "-")
	language := ProblemLanguage
	doc := lantern.Problem{Schema: lantern.Schema, Type: &kind, Status: int64(p.Status), Code: p.Code, Language: &language}
	if title != "" {
		doc.Title = &title
	}
	if p.Detail != "" {
		detail := p.Detail
		doc.Detail = &detail
	}
	return doc
}

// NotFound is the 404 a Library answers for a file or a route it does not have.
func NotFound(detail string) *Problem { return NewProblem(404, "not_found", detail) }

// Gone is the 410 for something that expired: a file id, a cursor.
func Gone(detail string) *Problem { return NewProblem(410, "gone", detail) }

// Unavailable is the 503 of a server that scans or is in maintenance, with Retry-After in seconds.
func Unavailable(detail string, retryAfter int) *Problem {
	p := NewProblem(503, "unavailable", detail)
	if retryAfter > 0 {
		p.Header = http.Header{"Retry-After": {strconv.Itoa(retryAfter)}}
	}
	return p
}

func badRequest(detail string) *Problem { return NewProblem(400, "bad_request", detail) }

func unauthorized(detail string, invalidToken bool) *Problem {
	challenge := `Bearer realm="lantern"`
	if invalidToken {
		challenge += `, error="invalid_token"`
	}
	p := NewProblem(401, "unauthorized", detail)
	p.Header = http.Header{"Www-Authenticate": {challenge}}
	return p
}

func methodNotAllowed(allowed []string) *Problem {
	p := NewProblem(405, "bad_request", "This route does not take that method.")
	p.Header = http.Header{"Allow": {strings.Join(allowed, ", ")}}
	return p
}

// writeProblem answers a request with an error: the document, never a 2xx, no body for a HEAD.
func (s *Server) writeProblem(w http.ResponseWriter, r *http.Request, p *Problem) {
	body, err := json.Marshal(p.Document())
	if err != nil {
		body = []byte(`{"schema":1,"status":500,"code":"internal"}`)
		p = NewProblem(500, "internal", "")
	}
	h := w.Header()
	setCaching(h, r)
	for k, v := range p.Header {
		h[http.CanonicalHeaderKey(k)] = v
	}
	h.Set("Content-Type", "application/problem+json")
	h.Set("Content-Language", ProblemLanguage)
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(p.Status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}
