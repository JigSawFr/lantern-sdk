// SPDX-License-Identifier: MIT

package static_test

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/boreale-labs/lantern-sdk/go/static"
)

// A path a document may hold never leaves the root: no scheme, no leading /, no .. part, no \, no query.
func FuzzRelativeOK(f *testing.F) {
	for _, s := range []string{"v1/blobs/sha256/ab", "../x", "/x", "a:b", "a/../b", `a\b`, "a?b", "a#b", "", "é/ü"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !static.RelativeOK(s) {
			return
		}
		// Only what names another address matters: the reader joins the path literally and never
		// decodes it, so "%2F0" is a file name, not "/0".
		u, err := url.Parse(s)
		if err == nil && (u.IsAbs() || u.Host != "") {
			t.Fatalf("%q is accepted but names an address", s)
		}
		for _, part := range strings.Split(s, "/") {
			if part == ".." {
				t.Fatalf("%q is accepted with a .. part", s)
			}
		}
		if strings.HasPrefix(s, "/") || strings.ContainsAny(s, `\?#`) {
			t.Fatalf("%q is accepted", s)
		}
	})
}

// A page that is any bytes is a document or an error, never a panic.
func FuzzReadPage(f *testing.F) {
	f.Add([]byte(`{"schema":1,"items":[],"total":0,"next":null}`))
	f.Add([]byte(`{"schema":1,"items":[{"id":1}],"next":"2"}`))
	f.Add([]byte(`{"schema":2}`))
	f.Add([]byte(`[`))
	hello := []byte(`{"schema":1,"uid":"3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f","name":"x","base":".","versions":[1],"platforms":["switch"],` +
		`"account":{"state":"anonymous","scopes":["library"]},"features":{"library":1},"static":{"generated":"2026-12-04T12:00:00Z","page_size":100}}`)
	f.Fuzz(func(t *testing.T, page []byte) {
		dir := t.TempDir()
		os.MkdirAll(filepath.Join(dir, "v1", "apps", "switch", "pages"), 0o755)
		os.WriteFile(filepath.Join(dir, "lantern.json"), hello, 0o644)
		os.WriteFile(filepath.Join(dir, "v1", "apps", "switch", "pages", "1.json"), page, 0o644)
		lib, err := static.Open(dir, static.Options{})
		if err != nil {
			t.Fatal(err)
		}
		defer lib.Close()
		n := 0
		for _, err := range lib.Apps(context.Background(), "switch") {
			if err != nil {
				return
			}
			if n++; n > 100000 {
				t.Fatal("a page without end")
			}
		}
	})
}
