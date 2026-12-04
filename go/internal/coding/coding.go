// SPDX-License-Identifier: MIT

// Package coding is the content codings of SPEC.md § 2.1: br (RFC 7932), zstd (RFC 8878) and gzip,
// to write a response with the one a client asks for and to read one back, never beyond a limit.
package coding

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// The names of the codings, as Accept-Encoding and Content-Encoding spell them.
const (
	Brotli = "br"
	Zstd   = "zstd"
	Gzip   = "gzip"
)

// Request is what a client sends in Accept-Encoding to be answered with a coding it reads.
const Request = "br, zstd, gzip"

const (
	brotliQuality = 4 // JSON gains little from more, and it costs a request's time
	gzipLevel     = 6 // as before
	zstdWindow    = 8 << 20
)

// preferred is the order of a tie between codings the client weighs alike.
var preferred = [...]string{Brotli, Zstd, Gzip}

// Choose is the coding Accept-Encoding asks for (SPEC.md § 2.1): the one with the highest weight,
// `*` standing for the codings not named, a tie going to br, then zstd, then gzip. "" when the
// client takes none of them, and the JSON is sent as it is.
func Choose(header string) string {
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
	best, top := "", 0.0
	for _, name := range preferred {
		q, ok := accepted[name]
		if !ok {
			q = accepted["*"]
		}
		if q > top {
			best, top = name, q
		}
	}
	return best
}

var (
	encoderOnce sync.Once
	encoder     *zstd.Encoder
)

// Encode compresses body with the named coding.
func Encode(name string, body []byte) ([]byte, error) {
	switch name {
	case Gzip:
		var z bytes.Buffer
		w, _ := gzip.NewWriterLevel(&z, gzipLevel)
		if _, err := w.Write(body); err != nil {
			return nil, err
		}
		if err := w.Close(); err != nil {
			return nil, err
		}
		return z.Bytes(), nil
	case Zstd:
		encoderOnce.Do(func() {
			// EncodeAll is safe for concurrent use; a nil writer is all it needs
			encoder, _ = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1),
				zstd.WithWindowSize(1<<20))
		})
		if encoder == nil {
			return nil, errors.New("zstd: no encoder")
		}
		return encoder.EncodeAll(body, nil), nil
	case Brotli:
		var z bytes.Buffer
		w := brotli.NewWriterLevel(&z, brotliQuality)
		if _, err := w.Write(body); err != nil {
			return nil, err
		}
		if err := w.Close(); err != nil {
			return nil, err
		}
		return z.Bytes(), nil
	}
	return nil, fmt.Errorf("coding: %q is not a coding this library writes", name)
}

// Known tells whether Reader reads the named coding; identity and no coding are the bytes as they are.
func Known(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "identity", Gzip, Zstd, Brotli:
		return true
	}
	return false
}

// Reader decodes r, a body sent with the named Content-Encoding. The caller bounds what it reads
// (io.LimitReader): a small body may inflate a lot, and no decoder here is asked to keep more than
// its window in memory. close frees the decoder; it does not close r.
func Reader(name string, r io.Reader) (out io.Reader, close func(), err error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "identity":
		return r, func() {}, nil
	case Gzip, "x-gzip":
		z, err := gzip.NewReader(r)
		if err != nil {
			return nil, nil, err
		}
		return z, func() { _ = z.Close() }, nil
	case Zstd:
		d, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(zstdWindow),
			zstd.WithDecoderMaxMemory(64<<20))
		if err != nil {
			return nil, nil, err
		}
		return d, d.Close, nil
	case Brotli:
		return brotli.NewReader(r), func() {}, nil
	}
	return nil, nil, fmt.Errorf("coding: %q is not a coding this library reads", name)
}
