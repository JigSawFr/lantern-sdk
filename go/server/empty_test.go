// SPDX-License-Identifier: MIT

package server

import (
	"context"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// emptyLibrary holds nothing: the fuzz targets need a library that is not in the way.
type emptyLibrary struct{}

func (emptyLibrary) Apps(context.Context) ([]lantern.App, error) { return nil, nil }
func (emptyLibrary) File(context.Context, string) (File, error)  { return File{}, NotFound("none") }
