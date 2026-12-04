// SPDX-License-Identifier: MIT

package server

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// Browsers (SPEC.md § 2.5): what a preflight may ask for, and what a page may read of an answer.
const (
	corsMethods = "GET, HEAD, POST, PUT, PATCH, DELETE"
	corsMaxAge  = 600
)

var corsHeaders = []string{
	"Authorization", "Content-Type", "Content-Digest", "Signature", "Signature-Input", "Accept-Schema",
	"Lantern-Platform", "Lantern-Save-Kind", "Lantern-Save-Slot", "Lantern-Game-Version", "Lantern-Profile",
	"Lantern-Note", "Lantern-Save-Encryption", "Upload-Offset", "If-Match", "If-None-Match", "If-Range",
	"Range", "Last-Event-ID",
}

var corsExposed = strings.Join([]string{
	"Date", "ETag", "Content-Range", "Accept-Ranges", "Repr-Digest", "Retry-After", "WWW-Authenticate",
	"Accept-Signature", "Upload-Offset", "Upload-Length", "Lantern-Chunk-Size", "Allow", "Deprecation",
	"Sunset", "Link",
}, ", ")

// regexpOrigin is an origin as a browser writes it: a scheme, a host and a port, without a path.
func regexpOrigin() *regexp.Regexp {
	return regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?$|^https?://\[[0-9A-Fa-f:.]+\](?::[0-9]{1,5})?$`)
}

// corsRoute reports whether path is a route of the text: the handshake, or any below the base.
func (s *Server) corsRoute(path string) bool {
	return path == "/.well-known/lantern" || strings.HasPrefix(path, s.base+"/")
}

// corsAllow is the Access-Control-Allow-Origin of a request: "*", or its Origin when the server
// allows it; "" when it does not (or the request has no Origin, or is not to a route of the text).
func (s *Server) corsAllow(r *http.Request) string {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if len(s.origins) == 0 || origin == "" || !s.corsRoute(r.URL.Path) {
		return ""
	}
	if s.origins["*"] {
		return "*"
	}
	if s.origins[origin] {
		return origin
	}
	return ""
}

// preflight is a browser's preflight (SPEC.md § 2.5, L-2.5-3): 204 with what a page may send, on any
// route and without a token. An OPTIONS that is not one, or of an origin not allowed, is a method no
// route takes.
func (s *Server) preflight(w http.ResponseWriter, r *http.Request) {
	if s.corsAllow(r) == "" || r.Header.Get("Access-Control-Request-Method") == "" {
		s.writeProblem(w, r, methodNotAllowed(strings.Split(corsMethods, ", ")))
		return
	}
	var allowed []string
	for _, asked := range strings.Split(r.Header.Get("Access-Control-Request-Headers"), ",") {
		asked = strings.TrimSpace(asked)
		for _, known := range corsHeaders {
			if strings.EqualFold(asked, known) && asked != "" {
				allowed = append(allowed, known)
			}
		}
	}
	if len(allowed) == 0 {
		allowed = corsHeaders
	}
	h := w.Header()
	h.Set("Access-Control-Allow-Methods", corsMethods)
	h.Set("Access-Control-Allow-Headers", strings.Join(allowed, ", "))
	h.Set("Access-Control-Max-Age", strconv.Itoa(corsMaxAge))
	h.Set("Cache-Control", "no-store")
	h.Set("Vary", "Access-Control-Request-Headers")
	h.Set("Content-Length", "0")
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Access-Control-Request-Private-Network")), "true") {
		h.Set("Access-Control-Allow-Private-Network", "true")
	}
	w.WriteHeader(http.StatusNoContent)
}

// responseWriter adds, before the first byte, the headers every answer carries: those of an origin
// the server allows (L-2.5-2), errors included, and Strict-Transport-Security (L-2-11). Never a
// credential: no Access-Control-Allow-Credentials (L-2.5-5).
type responseWriter struct {
	http.ResponseWriter
	s     *Server
	r     *http.Request
	wrote bool
}

func (w *responseWriter) WriteHeader(status int) {
	if w.wrote {
		return
	}
	w.wrote = true
	h := w.Header()
	// Nothing a server sends is HTML, whatever a request put in it: a browser must not guess otherwise.
	h.Set("X-Content-Type-Options", "nosniff")
	if allow := w.s.corsAllow(w.r); allow != "" {
		h.Set("Access-Control-Allow-Origin", allow)
		if !(status == http.StatusNoContent && w.r.Method == http.MethodOptions) {
			h.Set("Access-Control-Expose-Headers", corsExposed)
		}
	}
	if len(w.s.origins) > 0 && !w.s.origins["*"] && w.s.corsRoute(w.r.URL.Path) {
		vary := h.Get("Vary")
		switch {
		case vary == "":
			h.Set("Vary", "Origin")
		case !strings.Contains(strings.ToLower(", "+strings.ReplaceAll(vary, ", ", ", ")+","), ", origin,"):
			h.Set("Vary", vary+", Origin")
		}
	}
	if w.s.hsts || w.r.TLS != nil {
		h.Set("Strict-Transport-Security", "max-age="+strconv.Itoa(w.s.hstsAge))
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *responseWriter) Write(p []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *responseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
