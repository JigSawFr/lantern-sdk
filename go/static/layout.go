// SPDX-License-Identifier: MIT

// Package static reads and writes static libraries (SPEC.md § 21): a library's read routes as plain
// files, on a web host (GitHub Pages, a NAS), a USB key or an SD card.
//
// Reading one (§ 21.3):
//
//	lib, _ := static.Open("https://lea.example.org/library/", static.Options{}) // or file:///media/usb/library, or a folder
//	hello, _ := lib.Handshake(ctx)                                               // lantern.json, with its `static`
//	for app, err := range lib.Apps(ctx, "switch") { … }
//	todo, _ := lib.Missing(ctx, "switch", installed, []string{"update", "dlc"}, nil, nil) // § 6.3, computed here
//	err = lib.DownloadApp(ctx, todo[0], "frostline.nsz")                          // checked by its size and SHA-256
//
// Every file is read as JSON whatever its Content-Type (L-21.3-1), each file a document points at only
// by a path relative to the root (L-21.1-2), checked by its size and SHA-256 as from a server; what is
// missing and the homebrew to update are computed from the pages, by the rules a server follows
// (L-21.3-2). A document of a newer `schema` is absent (lantern.ErrNewerSchema). Over HTTP, HTTPS but on
// loopback (§ 2). A static library has no token: nothing is sent but GET requests without credentials.
//
// Writing one, the generator of the static profile: Export writes a Source (apps, titles, homebrew
// and cheat sets, and their files) into a folder, FromServer takes the Source of a server.Library, and
// FromFolder builds one from a folder of files and a metadata file (the lantern-static command).
// An export replaces the lantern.json and v1/ of an earlier one, and nothing else of its folder; the
// same library gives the same pages.
package static

import (
	"fmt"
	"strings"
)

// HandshakeFile is the handshake's file, below the root (SPEC.md § 21.1).
const HandshakeFile = "lantern.json"

// DefaultPageSize is the size of a page when none is asked for (SPEC.md § 21.2).
const DefaultPageSize = 100

// MaxPageSize is the largest page a static library writes (SPEC.md § 13).
const MaxPageSize = 1000

// NotStatic are the families a static library cannot offer (SPEC.md § 21.2): 0 in its handshake.
var NotStatic = []string{
	"changes", "sections", "saves", "encrypted_saves", "requests", "pairing", "signatures", "admin",
	"events", "peers", "sync",
}

// Kind is a read route of a static library (SPEC.md § 21.1), for Layout.
type Kind string

// The kinds of file of a static library.
const (
	KindHandshake Kind = "handshake" // lantern.json
	KindApps      Kind = "apps"      // a page of a platform's apps: platform and page
	KindTitles    Kind = "titles"    // a page of every title of a platform: platform and page
	KindHomebrew  Kind = "homebrew"  // a page of a platform's homebrew: platform and page
	KindTitle     Kind = "title"     // a title: platform and ident (its id)
	KindEntry     Kind = "entry"     // a homebrew entry: platform and ident (its id)
	KindCheats    Kind = "cheats"    // a title's cheat sets: platform and ident (the title id)
	KindCheat     Kind = "cheat"     // a cheat set's text: ident (its id)
	KindBlob      Kind = "blob"      // a file by its SHA-256: ident
	KindChunks    Kind = "chunks"    // a file's chunk index by the file's SHA-256: ident
)

// Layout is the file of a read route, relative to the root (SPEC.md § 21.1). A page has a platform and
// a number from 1; a title, an entry and a title's cheats have a platform and an id; a cheat set's text,
// a blob and a chunk index have an id (the cheat's, or the SHA-256 of the file) alone.
func Layout(kind Kind, platform, ident string, page int) (string, error) {
	switch kind {
	case KindHandshake:
		return HandshakeFile, nil
	case KindApps, KindTitles, KindHomebrew:
		if platform == "" || page < 1 {
			return "", fmt.Errorf("static: a page has a platform and a number, from 1")
		}
		if err := segment(platform, "platform"); err != nil {
			return "", err
		}
		return fmt.Sprintf("v1/%s/%s/pages/%d.json", kind, platform, page), nil
	case KindTitle, KindEntry, KindCheats:
		if platform == "" || ident == "" {
			return "", fmt.Errorf("static: %s has a platform and an id", kind)
		}
		if err := segment(platform, "platform"); err != nil {
			return "", err
		}
		if err := segment(ident, "id"); err != nil {
			return "", err
		}
		family := map[Kind]string{KindTitle: "titles", KindEntry: "homebrew", KindCheats: "cheats"}[kind]
		return fmt.Sprintf("v1/%s/%s/%s.json", family, platform, ident), nil
	case KindCheat:
		if err := segment(ident, "cheat id"); err != nil {
			return "", err
		}
		return "v1/cheats/" + ident + ".txt", nil
	case KindBlob:
		if err := segment(ident, "SHA-256"); err != nil {
			return "", err
		}
		return "v1/blobs/sha256/" + ident, nil
	case KindChunks:
		if err := segment(ident, "SHA-256"); err != nil {
			return "", err
		}
		return "v1/chunks/sha256/" + ident + ".json", nil
	}
	return "", fmt.Errorf("static: no route %q", kind)
}

// segment refuses a value that is not one path part: empty, longer than 128 bytes, with a separator,
// or . or ..
func segment(value, what string) error {
	if value == "" || len(value) > 128 || strings.ContainsAny(value, `/\`) || value == "." || value == ".." ||
		strings.ContainsAny(value, "?#\x00") {
		return fmt.Errorf("static: %q is not a %s", clip(value, 80), what)
	}
	return nil
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// RelativeOK reports whether a document's `file`, or an image's `url`, is a path relative to the root
// (SPEC.md § 21.1, L-21.1-2): without a scheme, a leading `/`, a `..` part, a `\`, or a query.
func RelativeOK(path string) bool {
	if path == "" || len(path) > 4096 || strings.HasPrefix(path, "/") || strings.ContainsAny(path, `\?#`) {
		return false
	}
	if i := strings.IndexByte(path, ':'); i > 0 && schemeLike(path[:i]) {
		return false
	}
	for _, part := range strings.Split(path, "/") {
		if part == ".." {
			return false
		}
	}
	return true
}

// schemeLike is a URI scheme: a letter, then letters, digits, '+', '-' and '.'.
func schemeLike(s string) bool {
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		case i > 0 && (r >= '0' && r <= '9' || r == '+' || r == '-' || r == '.'):
		default:
			return false
		}
	}
	return s != ""
}
