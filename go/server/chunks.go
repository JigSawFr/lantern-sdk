// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"io"
	"net/http"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// Differential updates (SPEC.md § 22): a library that gives `chunks` to an app or a package (its index, written once)
// implements ChunkSource, and the server serves each index at <base>/v1/chunks/sha256/{hex}, to whoever may read its file.

// ChunkSource is the family `deltas`: the chunk indexes of the files the library gives `chunks` to (L-22.1-1).
type ChunkSource interface {
	// ChunkIndex is the index of the file of that SHA-256: its bytes, in canonical JSON, as the `chunks` of its app or
	// package gives their size and SHA-256; nil for a file that has none.
	ChunkIndex(ctx context.Context, sha256 string) ([]byte, error)
}

func (s *Server) chunkSource() ChunkSource {
	if c, ok := s.lib.(ChunkSource); ok && s.listed("deltas") {
		return c
	}
	return nil
}

// ChunkURL is the address of the chunk index of the file of that SHA-256, as an app's `chunks.url` gives it.
func ChunkURL(base, sha256 string) string { return base + "/v1/chunks/sha256/" + sha256 }

// handleChunkIndex is GET <base>/v1/chunks/sha256/{hex} (SPEC.md § 22.1): the index of a file the caller may read, for
// every file the server gives `chunks` for (L-22.1-2); 404 otherwise, as for a file it does not have.
func (s *Server) handleChunkIndex(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	platform, p := platformOf(r, q, false)
	if p != nil {
		return p
	}
	sha := argsOf(r)[0]
	if !lantern.SHA256Pattern.MatchString(sha) {
		return NotFound("A file is named by its SHA-256, lower-case hex.")
	}
	_, chunked, found, err := s.fileFor(r.Context(), r, callerOf(r), platform, sha)
	if err != nil {
		return s.fail(r, err)
	}
	var raw []byte
	if found && chunked {
		if raw, err = s.chunkSource().ChunkIndex(r.Context(), sha); err != nil {
			return s.fail(r, err)
		}
	}
	if raw == nil {
		return NotFound("This file has no chunk index: read it whole.")
	}
	file := FileOfBytes(raw)
	file.ContentType, file.Immutable = "application/json", true
	file.Open = func() (io.ReadSeekCloser, error) { return nopCloser{bytes.NewReader(raw)}, nil }
	return s.serveFile(w, r, file)
}

// WithChunks gives `chunks` to each app's file and each homebrew package's, cut by lantern-cdc-1 with a chunker of that
// size, a power of two from 65536 to 4194304 (0: the one that suits the file's size), when it is added: the library reads
// each file once. It offers the family `deltas`.
func WithChunks(size int64) MemoryOption {
	return func(m *MemoryLibrary) {
		m.chunkSize, m.chunks = size, map[string][]byte{}
		m.families["deltas"] = true
	}
}

// ChunkIndex implements ChunkSource.
func (m *MemoryLibrary) ChunkIndex(_ context.Context, sha256 string) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.chunks[sha256], nil
}

// chunked is the `chunks` of a file, its index kept; nil for an empty file, which has none.
func (m *MemoryLibrary) chunked(file File) (*lantern.ChunksRef, error) {
	if m.chunks == nil || file.Size == 0 || file.Open == nil {
		return nil, nil
	}
	f, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	_, raw, err := lantern.BuildChunkIndex(data, m.chunkSize)
	if err != nil {
		return nil, err
	}
	ref := lantern.ChunksRefFor(ChunkURL(m.base, file.SHA256), raw)
	m.mu.Lock()
	m.chunks[file.SHA256] = raw
	m.mu.Unlock()
	return &ref, nil
}
