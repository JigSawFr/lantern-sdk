// SPDX-License-Identifier: MIT

package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// File is a file the server serves (SPEC.md § 6.6): its size and SHA-256 are known beforehand (a
// server hashes a file before it lists it, L-6.1-1), and Open gives its bytes, which the server
// reads from the start of the range asked and closes.
type File struct {
	Size   int64
	SHA256 string // lower-case hex
	// ContentType is the file's media type; application/octet-stream when empty.
	ContentType string
	// Immutable says what its address names never changes (an image or a chunk named by its SHA-256, SPEC.md
	// § 14, L-14-5): the answer is kept for a year.
	Immutable bool
	Open      func() (io.ReadSeekCloser, error)
}

// FileOfPath is the file at path, hashed now.
func FileOfPath(path string) (File, error) {
	f, err := os.Open(path)
	if err != nil {
		return File{}, err
	}
	defer f.Close()
	h, err := lantern.SHA256Reader(f)
	if err != nil {
		return File{}, err
	}
	return File{
		Size: h.Size(), SHA256: h.Hex(),
		Open: func() (io.ReadSeekCloser, error) { return os.Open(path) },
	}, nil
}

// FileOfBytes is a file held in memory.
func FileOfBytes(data []byte) File {
	sum := sha256.Sum256(data)
	return File{
		Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:]),
		Open: func() (io.ReadSeekCloser, error) { return nopCloser{strings.NewReader(string(data))}, nil },
	}
}

type nopCloser struct{ io.ReadSeeker }

func (nopCloser) Close() error { return nil }

// ETag is the file's strong entity tag, from its content: the same file gives the same one.
func (f File) ETag() string { return `"` + f.SHA256[:32] + `"` }

var byteRange = regexp.MustCompile(`^\s*bytes\s*=\s*(\d*)\s*-\s*(\d*)\s*$`)

const unsatisfiable = -1

// parseRange is the first and last byte of a single range (RFC 9110 § 14); ok is false for a header
// to ignore (another unit, several ranges, nonsense), and first is unsatisfiable (-1) for a range
// outside the file.
func parseRange(header string, size int64) (first, last int64, ok bool) {
	m := byteRange.FindStringSubmatch(header)
	if m == nil || (m[1] == "" && m[2] == "") {
		return 0, 0, false
	}
	if m[1] == "" { // a suffix: the last n bytes
		n := atoi(m[2])
		if n == 0 || size == 0 {
			return unsatisfiable, 0, true
		}
		return max(0, size-n), size - 1, true
	}
	first = atoi(m[1])
	last = size - 1
	if m[2] != "" {
		last = atoi(m[2])
		if last < first {
			return 0, 0, false
		}
	}
	if first >= size {
		return unsatisfiable, 0, true
	}
	return first, min(last, size-1), true
}

// atoi reads digits; a number beyond an int64 is the largest.
func atoi(digits string) int64 {
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil {
		return 1<<63 - 1
	}
	return n
}

// serveFile answers a GET or a HEAD of a file as SPEC.md § 6.6 wants it: a strong ETag, Repr-Digest
// (the whole file's SHA-256) on every answer, ranged or not and on HEAD, Accept-Ranges, a single byte
// range (206), 416 with Content-Range outside the file, If-Range, no Content-Encoding.
func (s *Server) serveFile(w http.ResponseWriter, r *http.Request, file File) *Problem {
	digest, err := lantern.FormatDigest(file.SHA256)
	if err != nil {
		return NewProblem(500, "internal", "The server failed; try again later.")
	}
	h := w.Header()
	setCaching(h, r)
	contentType := file.ContentType
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	if file.Immutable {
		visibility := "public"
		if r.Header.Get("Authorization") != "" {
			visibility = "private"
		}
		h.Set("Cache-Control", visibility+", max-age=31536000, immutable")
	}
	h.Set("Content-Type", contentType)
	h.Set("Accept-Ranges", "bytes")
	h.Set("ETag", file.ETag())
	h.Set("Repr-Digest", digest)
	status, first, last := http.StatusOK, int64(0), file.Size-1
	if asked := r.Header.Get("Range"); asked != "" {
		if ifRange := strings.TrimSpace(r.Header.Get("If-Range")); ifRange == "" || ifRange == file.ETag() {
			if a, b, ok := parseRange(asked, file.Size); ok {
				if a == unsatisfiable {
					p := NewProblem(416, "bad_request", fmt.Sprintf("The file is %d bytes.", file.Size))
					p.Title = titles[416]
					p.Header = http.Header{"Content-Range": {fmt.Sprintf("bytes */%d", file.Size)}}
					return p
				}
				status, first, last = http.StatusPartialContent, a, b
				h.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", first, last, file.Size))
			}
		}
	}
	length := int64(0)
	if file.Size > 0 {
		length = last - first + 1
	}
	h.Set("Content-Length", strconv.FormatInt(length, 10))
	if r.Method == http.MethodHead || length == 0 {
		w.WriteHeader(status)
		return nil
	}
	body, err := file.Open()
	if err != nil {
		return NewProblem(500, "internal", "The server failed; try again later.")
	}
	defer body.Close()
	if _, err := body.Seek(first, io.SeekStart); err != nil {
		return NewProblem(500, "internal", "The server failed; try again later.")
	}
	w.WriteHeader(status)
	// The file shrank under us: stop rather than lie about the length (the client's check of its
	// SHA-256 refuses what it got).
	_, _ = io.CopyN(w, body, length)
	return nil
}
