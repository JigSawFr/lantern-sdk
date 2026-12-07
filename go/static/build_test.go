// SPDX-License-Identifier: MIT

package static_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
	"github.com/boreale-labs/lantern-sdk/go/static"
)

// folder is a folder of fictional files and the metadata that describes them.
func folder(t *testing.T, metadata string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{
		"games/frostline.nsz":   string(demo.Blob("frostline", 3000)),
		"cheats/frostline.txt":  "[Boost]\n04000000 00123456 00000063\n",
		"homebrew/nightjar.nro": string(demo.Blob("nightjar", 500)),
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if metadata != "" {
		if err := os.WriteFile(filepath.Join(dir, static.MetadataFile), []byte(metadata), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const metadata = `{"schema": 1, "name": "Lea's library", "language": "en", "future": {"x": 1},
 "apps": [{"path": "games/frostline.nsz", "platform": "switch", "title_id": "0100ABCD00010000", "app_id": "0100ABCD00010000",
           "type": "base", "version_code": 0, "name": "Frostline Tales", "format": "nsz", "requires": ["fs-compression"],
           "mirrors": ["https://mirror.example.org/frostline.nsz"]}],
 "titles": [{"platform": "switch", "title_id": "0100ABCD00010000", "name": "Frostline Tales", "genres": ["adventure"]}],
 "homebrew": [{"path": "homebrew/nightjar.nro", "format": "nro",
               "entry": {"id": "org.example.nightjar", "platform": "switch", "kind": "app", "name": "Night Jar", "version": "1.0.0", "build": 4}}],
 "cheats": [{"platform": "switch", "title_id": "0100ABCD00010000", "build_id": "0A1B2C3D4E5F6A7B", "source": "Lea", "path": "cheats/frostline.txt"}]}`

func TestFromFolder(t *testing.T) {
	ctx := context.Background()
	dir := folder(t, metadata)
	meta, err := static.ReadMetadata(filepath.Join(dir, static.MetadataFile))
	if err != nil {
		t.Fatal(err)
	}
	src, err := static.FromFolder(dir, meta)
	if err != nil {
		t.Fatal(err)
	}
	var sums []string
	for i := range 2 { // the same files give the same pages
		out := t.TempDir()
		if _, err := static.Export(out, src, static.ExportOptions{UID: demo.UID, Name: meta.Name, Generated: when}); err != nil {
			t.Fatal(err)
		}
		sums = append(sums, lantern.SHA256Hex([]byte(strings.Join(sortedTree(t, out), "\n"))))
		if i > 0 {
			continue
		}
		lib := open(t, out)
		for a, err := range lib.Apps(ctx, "switch") {
			if err != nil || *a.Name != "Frostline Tales" || a.Added != nil || len(a.Mirrors) != 1 || a.Requires[0] != "fs-compression" {
				t.Fatalf("the app: %+v, %v", a, err)
			}
			if err := lib.DownloadApp(ctx, a, filepath.Join(t.TempDir(), "x"), nil); err != nil {
				t.Fatal(err)
			}
		}
		entry, err := lib.HomebrewEntry(ctx, "switch", "org.example.nightjar")
		if err != nil || entry.Package.Path == nil || *entry.Package.Path != "/switch/org.example.nightjar/org.example.nightjar.nro" {
			t.Fatalf("the entry: %+v, %v", entry, err)
		}
		sets, err := lib.Cheats(ctx, "switch", "0100ABCD00010000")
		if err != nil || len(sets) != 1 || !strings.HasPrefix(sets[0].ID, "cs_") {
			t.Fatalf("cheats: %v, %v", sets, err)
		}
	}
	if sums[0] != sums[1] {
		t.Error("two exports of the same folder differ")
	}
}

func sortedTree(t *testing.T, root string) []string {
	t.Helper()
	files := tree(t, root)
	var out []string
	for _, k := range keys(files) {
		out = append(out, k+"="+lantern.SHA256Hex(files[k]))
	}
	return out
}

func TestMetadataRefusals(t *testing.T) {
	dir := folder(t, "")
	write := func(content string) string {
		p := filepath.Join(dir, "m.json")
		os.WriteFile(p, []byte(content), 0o644)
		return p
	}
	for name, content := range map[string]string{
		"not JSON":       `{`,
		"no schema":      `{"apps": []}`,
		"a float schema": `{"schema": 1.5}`,
		"a newer schema": `{"schema": 2, "apps": []}`,
		"an array":       `[]`,
	} {
		if _, err := static.ReadMetadata(write(content)); !errors.Is(err, static.ErrMetadata) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := static.ReadMetadata(filepath.Join(dir, "none.json")); !errors.Is(err, static.ErrMetadata) {
		t.Errorf("no file: %v", err)
	}
	apps := func(path string) *static.Metadata {
		return &static.Metadata{Schema: 1, Apps: []static.AppMeta{{Path: path, Platform: "switch", TitleID: "0100ABCD00010000", AppID: "0100ABCD00010000", Type: "base", Format: "nsz"}}}
	}
	for _, bad := range []string{"../outside", "/etc/passwd", "games", "missing.nsz", "https://example.org/x"} {
		if _, err := static.FromFolder(dir, apps(bad)); !errors.Is(err, static.ErrMetadata) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	twice := apps("games/frostline.nsz")
	twice.Apps = append(twice.Apps, twice.Apps[0])
	if _, err := static.FromFolder(dir, twice); !errors.Is(err, static.ErrMetadata) {
		t.Errorf("the same app twice: %v", err)
	}
	// an app that breaks its schema is not written
	bad := apps("games/frostline.nsz")
	bad.Apps[0].AppID = "not an id!"
	src, err := static.FromFolder(dir, bad)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := static.Export(t.TempDir(), src, static.ExportOptions{UID: demo.UID, Name: "x"}); err == nil {
		t.Error("an app that breaks its schema was written")
	}
}

func TestMakePackage(t *testing.T) {
	data := demo.Blob("x", 100)
	nro, f, err := static.MakePackage(data, "nro", "switch", "org.example.x", "x.nro", nil)
	if err != nil || nro.Path == nil || *nro.Path != "/switch/org.example.x/org.example.x.nro" || nro.Manifest != nil ||
		nro.File != f.SHA256 || nro.ManifestSHA256 != lantern.ManifestSHA256(lantern.ManifestOf(nro)) {
		t.Errorf("a single file: %+v, %v", nro, err)
	}
	ovl, _, err := static.MakePackage(data, "ovl", "switch", "org.example.x", "x.ovl", nil)
	if err != nil || *ovl.Path != "/switch/.overlays/x.ovl" {
		t.Errorf("an overlay: %+v, %v", ovl, err)
	}
	apk, _, err := static.MakePackage(data, "apk", "android", "org.example.x", "x.apk", []string{"aarch64"})
	if err != nil || apk.Path != nil || apk.ManifestSHA256 != lantern.ManifestSHA256(nil) {
		t.Errorf("a system installer's: %+v, %v", apk, err)
	}
	if _, _, err := static.MakePackage(data, "zip", "linux", "org.example.x", "x.zip", nil); err == nil {
		t.Error("bytes that are not an archive")
	}
}
