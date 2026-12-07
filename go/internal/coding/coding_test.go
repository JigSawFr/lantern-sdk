// SPDX-License-Identifier: MIT

package coding_test

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/boreale-labs/lantern-sdk/go/internal/coding"
)

func TestRoundTrip(t *testing.T) {
	doc := []byte(strings.Repeat(`{"schema":1,"name":"Lumen Drift"}`, 200))
	for _, name := range []string{coding.Brotli, coding.Zstd, coding.Gzip} {
		z, err := coding.Encode(name, doc)
		if err != nil || len(z) >= len(doc) {
			t.Fatalf("%s: %d bytes for %d (%v)", name, len(z), len(doc), err)
		}
		r, release, err := coding.Reader(name, bytes.NewReader(z))
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r)
		release()
		if err != nil || !bytes.Equal(got, doc) {
			t.Fatalf("%s: not the document back (%v)", name, err)
		}
	}
	// no coding, and identity: the bytes as they are
	for _, name := range []string{"", "identity", "IDENTITY"} {
		r, release, err := coding.Reader(name, bytes.NewReader(doc))
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(r)
		release()
		if !bytes.Equal(got, doc) {
			t.Fatalf("%q changed the bytes", name)
		}
	}
	if _, _, err := coding.Reader("deflate", bytes.NewReader(doc)); err == nil || coding.Known("deflate") {
		t.Fatal("deflate is not a coding this library reads")
	}
	if _, err := coding.Encode("deflate", doc); err == nil {
		t.Fatal("deflate is not a coding this library writes")
	}
}

func TestReadersRefuseWhatIsNotTheirCoding(t *testing.T) {
	junk := []byte("this is not compressed at all, and it is long enough to be read as a header")
	for _, name := range []string{coding.Brotli, coding.Zstd, coding.Gzip} {
		r, release, err := coding.Reader(name, bytes.NewReader(junk))
		if err != nil {
			continue // refused when opened
		}
		_, err = io.ReadAll(r)
		release()
		if err == nil {
			t.Fatalf("%s read junk without an error", name)
		}
	}
}

// A small body that inflates a lot is read only as far as the caller's limit.
func TestLimitBoundsWhatInflates(t *testing.T) {
	big := bytes.Repeat([]byte{'a'}, 8<<20)
	for _, name := range []string{coding.Brotli, coding.Zstd, coding.Gzip} {
		z, err := coding.Encode(name, big)
		if err != nil || len(z) > 1<<20 {
			t.Fatalf("%s: %d bytes (%v)", name, len(z), err)
		}
		r, release, err := coding.Reader(name, bytes.NewReader(z))
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(io.LimitReader(r, 1<<20))
		release()
		if err != nil || len(got) != 1<<20 {
			t.Fatalf("%s: read %d bytes (%v)", name, len(got), err)
		}
	}
}

func TestChoose(t *testing.T) {
	for ask, want := range map[string]string{
		"":                        "",
		"br":                      "br",
		"gzip, br":                "br",
		"gzip, zstd":              "zstd",
		"gzip;q=1, br;q=0.4":      "gzip",
		"br;q=0, zstd;q=0, *;q=1": "gzip",
		"BR;Q=0.5, ZSTD;q=0.6":    "zstd",
		"br;q=oops":               "",
		"identity":                "",
	} {
		if got := coding.Choose(ask); got != want {
			t.Errorf("%q: %q, want %q", ask, got, want)
		}
	}
}
