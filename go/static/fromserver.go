// SPDX-License-Identifier: MIT

package static

import (
	"context"
	"io"

	"github.com/boreale-labs/lantern-sdk/go/server"
)

// FromServer is the Source of a server's library (server.Library, which holds apps for now): its apps
// and their files, read through ctx. A server.MemoryLibrary is exported as it stands.
func FromServer(ctx context.Context, lib server.Library) (Source, error) {
	apps, err := lib.Apps(ctx)
	if err != nil {
		return Source{}, err
	}
	return Source{
		Apps: apps,
		File: func(id string) (File, bool) {
			f, err := lib.File(ctx, id)
			if err != nil || f.Open == nil {
				return File{}, false
			}
			return File{Size: f.Size, SHA256: f.SHA256, Open: func() (io.ReadCloser, error) { return f.Open() }}, true
		},
	}, nil
}
