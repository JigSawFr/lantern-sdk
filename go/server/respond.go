// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	lantern "github.com/JigSawFr/lantern-sdk/go"
)

// compressFrom is the size from which JSON is compressed: below it, compressing gains nothing.
const compressFrom = 512

// setCaching sets Vary and Cache-Control of an answer to r (SPEC.md § 14).
func setCaching(h http.Header, r *http.Request) {
	h.Set("Vary", "Authorization, Lantern-Platform, Accept-Language")
	if h.Get("Cache-Control") == "no-store" { // set before: a token or a code is never cached
		return
	}
	if r.Header.Get("Authorization") != "" {
		h.Set("Cache-Control", "private")
	} else {
		h.Set("Cache-Control", "no-cache")
	}
}

// acceptsGzip reads Accept-Encoding for gzip (SPEC.md § 2.1); zstd and br need packages the
// standard library does not have, so a client that asks for them alone gets JSON as it is.
func acceptsGzip(header string) bool {
	accepted := map[string]float64{}
	for _, part := range strings.Split(header, ",") {
		name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" {
			continue
		}
		q := 1.0
		for _, p := range strings.Split(params, ";") {
			k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
			if strings.EqualFold(strings.TrimSpace(k), "q") {
				f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
				if err != nil {
					f = 0
				}
				q = f
			}
		}
		accepted[name] = q
	}
	q, ok := accepted["gzip"]
	if !ok {
		q = accepted["*"]
	}
	return q > 0
}

// etagMatches is If-None-Match as HTTP says (SPEC.md § 14): `*`, or a tag compared weakly.
func etagMatches(header, etag string) bool {
	if header == "" {
		return false
	}
	for _, t := range strings.Split(header, ",") {
		t = strings.TrimPrefix(strings.TrimSpace(t), "W/")
		if t == "*" || t == etag {
			return true
		}
	}
	return false
}

// writeJSON answers with a document: a strong ETag on a 200 to GET or HEAD, 304 for an
// If-None-Match that holds it (SPEC.md § 14), compressed with gzip as Accept-Encoding asks, with an
// ETag of its own (SPEC.md § 2.1). A document is written as I-JSON: UTF-8, no byte order mark.
func (s *Server) writeJSON(w http.ResponseWriter, r *http.Request, status int, doc any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	// <, > and & are sent as \u003c, \u003e and \u0026: the same JSON, and never markup, whatever a client stored in a value
	enc.SetEscapeHTML(true)
	if err := enc.Encode(doc); err != nil {
		s.writeProblem(w, r, NewProblem(500, "internal", "The server failed; try again later."))
		return
	}
	body := bytes.TrimRight(buf.Bytes(), "\n")
	h := w.Header()
	setCaching(h, r)
	h.Set("Vary", h.Get("Vary")+", Accept-Encoding")
	h.Set("Content-Type", "application/json")
	sum := sha256.Sum256(body)
	tag := hex.EncodeToString(sum[:16])
	if len(body) >= compressFrom && acceptsGzip(r.Header.Get("Accept-Encoding")) {
		var z bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&z, 6)
		_, _ = zw.Write(body)
		_ = zw.Close()
		body = z.Bytes()
		h.Set("Content-Encoding", "gzip")
		tag += "-gzip"
	}
	if status == http.StatusOK && h.Get("Cache-Control") != "no-store" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		etag := `"` + tag + `"`
		h.Set("ETag", etag)
		if etagMatches(r.Header.Get("If-None-Match"), etag) {
			h.Del("Content-Type")
			h.Del("Content-Encoding")
			h.Set("Content-Length", "0")
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

// query reads the query of r as SPEC.md § 2.4 does: a parameter given twice is a 400, a parameter
// with an empty value is absent.
func query(r *http.Request) (map[string]string, *Problem) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, badRequest("The query is not well formed.")
	}
	out := map[string]string{}
	for k, v := range values {
		if len(v) > 1 {
			return nil, badRequest("Each query parameter is given once.")
		}
		if v[0] != "" {
			out[k] = v[0]
		}
	}
	return out, nil
}

// platformOf is the platform the client named (SPEC.md § 4.3): ?platform=, else the
// Lantern-Platform header; "" for every platform. A name that is not a platform's is a 400, and
// none where required.
func platformOf(r *http.Request, q map[string]string, required bool) (string, *Problem) {
	name := q["platform"]
	if name == "" {
		name = strings.TrimSpace(r.Header.Get("Lantern-Platform"))
	}
	if name == "" {
		if required {
			return "", badRequest("Name a platform: Lantern-Platform or ?platform= (SPEC.md § 4.3).")
		}
		return "", nil
	}
	if !lantern.IsPlatform(name) {
		return "", badRequest("That is not a platform's name.")
	}
	return name, nil
}
