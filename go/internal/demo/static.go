// SPDX-License-Identifier: MIT

package demo

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"io"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/static"
)

// StaticSource is the demo as a static library's source (SPEC.md § 21): the library's apps and their
// files, the titles of two of its games, a homebrew with an archive for its package and another with one
// file, cheat sets of its first game, and the chunk indexes of its larger files (SPEC.md § 22).
func StaticSource(ctx context.Context) (static.Source, error) {
	lib, err := Library()
	if err != nil {
		return static.Source{}, err
	}
	src, err := static.FromServer(ctx, lib)
	if err != nil {
		return src, err
	}
	for _, id := range []string{"0100AB1200010000", "0100CD3400020000"} {
		name := map[string]string{"0100AB1200010000": "Lumen Drift", "0100CD3400020000": "Copper Moth"}[id]
		src.Titles = append(src.Titles, lantern.Title{
			Platform: "switch", TitleID: id, Name: name, Language: ptr("en"), Genres: []string{"racing"},
			Summary: ptr("A fictional game."),
			Icon:    &lantern.Image{URL: "https://img.example.org/" + id + ".png", External: ptr(true)},
		})
	}
	// An image that is not the library's: a path of the server's own origin, which a static library leaves out.
	src.Titles[1].Banner = &lantern.Image{URL: "/media/" + src.Titles[1].TitleID + "/banner.png"}

	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	for _, f := range []struct{ name, body string }{
		{"switch/org.example.paperlamp/paperlamp.nro", string(Blob("paperlamp", 700))},
		{"switch/org.example.paperlamp/README.txt", "A fictional homebrew.\n"},
	} {
		w, err := zw.Create(f.name)
		if err != nil {
			return src, err
		}
		if _, err := w.Write([]byte(f.body)); err != nil {
			return src, err
		}
	}
	if err := zw.Close(); err != nil {
		return src, err
	}
	files := map[string]static.File{}
	for _, h := range []struct {
		id, name, format, fileName string
		data                       []byte
	}{
		{"org.example.paperlamp", "Paper Lamp", "zip", "paperlamp.zip", archive.Bytes()},
		{"org.example.nightjar", "Night Jar", "nro", "nightjar.nro", Blob("nightjar", 900)},
	} {
		pkg, f, err := static.MakePackage(h.data, h.format, "switch", h.id, h.fileName, nil)
		if err != nil {
			return src, err
		}
		files[f.SHA256] = f
		entry := lantern.Homebrew{
			ID: h.id, Platform: "switch", Kind: ptr("app"), Name: h.name, Version: "1.0.0", Build: 1, Package: pkg,
			Genres: []string{"other"}, Summary: ptr("A fictional homebrew."),
		}
		if h.id == "org.example.paperlamp" { // signed, by a fictional author's key made from a fixed seed
			key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
			entry.Signature = &lantern.Signature{
				Alg:       "ed25519",
				PublicKey: base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
				Value:     base64.StdEncoding.EncodeToString(ed25519.Sign(key, lantern.SignedMessage(&entry, pkg))),
			}
		}
		src.Homebrew = append(src.Homebrew, entry)
	}
	texts := map[string]static.File{}
	for i, c := range []struct{ build, source, text string }{
		{"0A1B2C3D4E5F6A7B", "Lea", "[Infinite boost]\n04000000 00123456 00000063\n"},
		{"0A1B2C3D4E5F6A7B", "Ilan", "[Slow comets]\n04000000 00123460 00000001\n"},
	} {
		f := static.FileOfBytes([]byte(c.text))
		id := fmt.Sprintf("cs_demo%02d", i+1)
		texts[id] = f
		src.Cheats = append(src.Cheats, lantern.CheatSet{
			ID: id, Platform: "switch", TitleID: "0100AB1200010000", BuildID: ptr(c.build), Source: ptr(c.source),
			Size: f.Size, SHA256: f.SHA256,
		})
	}
	apps := src.File
	src.File = func(id string) (static.File, bool) {
		if f, ok := files[id]; ok {
			return f, true
		}
		return apps(id)
	}
	src.CheatFile = func(id string) (static.File, bool) { f, ok := texts[id]; return f, ok }
	// The package's `file` is the SHA-256 MakePackage gave it: nothing to map.
	indexes := map[string][]byte{}
	for _, a := range src.Apps {
		if a.Size < 2000 {
			continue
		}
		f, _ := src.File(a.File[lastSlash(a.File)+1:])
		body, err := f.Open()
		if err != nil {
			return src, err
		}
		data, err := io.ReadAll(body)
		body.Close()
		if err != nil {
			return src, err
		}
		_, index, err := lantern.BuildChunkIndex(data, 65536)
		if err != nil {
			return src, err
		}
		indexes[a.SHA256] = index
	}
	src.ChunkIndex = func(sha string) ([]byte, bool) { raw, ok := indexes[sha]; return raw, ok }
	return src, nil
}

func lastSlash(s string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '/' {
			return i
		}
	}
	return -1
}
