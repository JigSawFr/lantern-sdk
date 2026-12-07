// SPDX-License-Identifier: MIT

package client_test

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync/atomic"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
)

// uploadServer is a server whose uploads announce chunk as their chunk size, and counts the PATCH it gets.
func uploadServer(t *testing.T, chunk int64) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var patches atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"schema":1,"upload":%q,"chunk_size":%d,"offset":0,"expires":"2030-01-01T00:00:00Z"}`, srv.URL+"/v1/uploads/u_1", chunk)
		case http.MethodHead:
			w.Header().Set("Upload-Offset", "0")
			w.Header().Set("Upload-Length", "10")
			w.Header().Set("Lantern-Chunk-Size", fmt.Sprint(chunk))
			w.WriteHeader(http.StatusNoContent)
		case http.MethodPatch:
			patches.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &patches
}

// GO-1: a server's chunk size is bounded where it is read (SPEC.md § 13), and a chunk is never allocated
// beyond what is left to send.
func TestHostileChunkSizeIsBounded(t *testing.T) {
	ctx := t.Context()
	meta := client.SaveMeta{Kind: "account"}
	huge := []int64{lantern.MaxUploadChunk + 1, 1 << 40, 1<<63 - 1}
	for _, chunk := range huge {
		srv, patches := uploadServer(t, chunk)
		c, _ := client.New(srv.URL, client.Options{})
		if _, err := c.StartSaveUpload(ctx, "0100000000000000", meta, 10, lantern.SHA256Hex(make([]byte, 10))); err == nil {
			t.Errorf("chunk_size %d taken", chunk)
		}
		if _, err := c.SaveUploadState(ctx, srv.URL+"/v1/uploads/u_1"); !errors.Is(err, lantern.ErrUnexpectedResponse) {
			t.Errorf("Lantern-Chunk-Size %d: %v", chunk, err)
		}
		if _, err := c.ContinueSaveUpload(ctx, srv.URL+"/v1/uploads/u_1", bytes.NewReader(make([]byte, 10)), nil); err == nil {
			t.Errorf("an upload with chunks of %d went on", chunk)
		}
		if patches.Load() != 0 {
			t.Errorf("chunk size %d: %d chunks sent", chunk, patches.Load())
		}
	}
}

func TestHostileChunkSizeAtTheBoundIsNotAllocated(t *testing.T) {
	srv, _ := uploadServer(t, lantern.MaxUploadChunk)
	c, _ := client.New(srv.URL, client.Options{})
	if st, err := c.SaveUploadState(t.Context(), srv.URL+"/v1/uploads/u_1"); err != nil || st.ChunkSize != lantern.MaxUploadChunk {
		t.Fatalf("a chunk size at the bound is refused: %+v %v", st, err)
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, _ = c.ContinueSaveUpload(t.Context(), srv.URL+"/v1/uploads/u_1", bytes.NewReader(make([]byte, 10)), nil)
	runtime.ReadMemStats(&after)
	if got := after.TotalAlloc - before.TotalAlloc; got > 4<<20 {
		t.Fatalf("an upload of 10 bytes allocated %d bytes", got)
	}
}
