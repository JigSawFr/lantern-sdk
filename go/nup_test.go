// SPDX-License-Identifier: MIT

package lantern_test

import (
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

// [L-A.1-2] [L-A.1-4] Where a nup is written and in which parts, against the specification's vectors.
func TestNupFilesVectors(t *testing.T) {
	var vectors struct {
		Cases []struct {
			Name        string `json:"name"`
			Title       string `json:"title"`
			AppID       string `json:"app_id"`
			VersionCode int64  `json:"version_code"`
			Size        int64  `json:"size"`
			FAT32       bool   `json:"fat32"`
			Files       []struct {
				Path string `json:"path"`
				Size int64  `json:"size"`
			} `json:"files"`
		} `json:"cases"`
	}
	testutil.Vectors(t, "nup-placement", &vectors)
	if len(vectors.Cases) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range vectors.Cases {
		got := lantern.NupFiles(c.Title, c.AppID, c.VersionCode, c.Size, c.FAT32)
		if len(got) != len(c.Files) {
			t.Errorf("%s: %d files, want %d", c.Name, len(got), len(c.Files))
			continue
		}
		var total int64
		for i, f := range c.Files {
			if got[i].Path != f.Path || got[i].Size != f.Size {
				t.Errorf("%s: file %d is %v, want %v", c.Name, i, got[i], f)
			}
			total += got[i].Size
		}
		if total != c.Size {
			t.Errorf("%s: the parts hold %d bytes, want %d", c.Name, total, c.Size)
		}
	}
}
