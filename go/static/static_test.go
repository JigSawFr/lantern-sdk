// SPDX-License-Identifier: MIT

package static_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
	"github.com/boreale-labs/lantern-sdk/go/internal/fold"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
	"github.com/boreale-labs/lantern-sdk/go/static"
)

var when = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

func export(t *testing.T, pageSize int) (string, static.Source) {
	t.Helper()
	src, err := demo.StaticSource(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if _, err := static.Export(out, src, static.ExportOptions{UID: demo.UID, Name: "Demo shelf", PageSize: pageSize, Generated: when}); err != nil {
		t.Fatal(err)
	}
	return out, src
}

func open(t *testing.T, root string) *static.Library {
	t.Helper()
	lib, err := static.Open(root, static.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lib.Close() })
	return lib
}

// The routes' files and the paths a document may hold are those of the specification's vectors.
func TestLayoutVectors(t *testing.T) {
	var v struct {
		Routes []struct{ Name, File string }
		Paths  []struct {
			Path     string
			Accepted bool
		}
	}
	testutil.Vectors(t, "static-layout", &v)
	const sha = "3a7bd3e2b4c1f0a9e8d7c6b5a4938271605f4e3d2c1b0a9f8e7d6c5b4a392817"
	calls := []func() (string, error){
		func() (string, error) { return static.Layout(static.KindHandshake, "", "", 0) },
		func() (string, error) { return static.Layout(static.KindApps, "switch", "", 1) },
		func() (string, error) { return static.Layout(static.KindApps, "switch", "", 2) },
		func() (string, error) { return static.Layout(static.KindTitle, "switch", "0100ABCD00010000", 0) },
		func() (string, error) { return static.Layout(static.KindTitles, "android", "", 1) },
		func() (string, error) { return static.Layout(static.KindHomebrew, "linux", "", 1) },
		func() (string, error) { return static.Layout(static.KindEntry, "switch", "org.example.frostline", 0) },
		func() (string, error) { return static.Layout(static.KindCheats, "switch", "0100ABCD00010000", 0) },
		func() (string, error) { return static.Layout(static.KindCheat, "", "cs_Jt3Vx0", 0) },
		func() (string, error) { return static.Layout(static.KindBlob, "", sha, 0) },
		func() (string, error) { return static.Layout(static.KindChunks, "", sha, 0) },
	}
	if len(calls) != len(v.Routes) {
		t.Fatalf("%d routes in the vectors, %d here", len(v.Routes), len(calls))
	}
	for i, r := range v.Routes {
		if got, err := calls[i](); err != nil || got != r.File {
			t.Errorf("%s: %q, %v; want %q", r.Name, got, err, r.File)
		}
	}
	for _, p := range v.Paths {
		if got := static.RelativeOK(p.Path); got != p.Accepted {
			t.Errorf("%q: accepted %v, want %v", p.Path, got, p.Accepted)
		}
	}
	for _, bad := range []struct {
		kind     static.Kind
		platform string
		ident    string
		page     int
	}{
		{static.KindApps, "switch", "", 0}, {static.KindApps, "../x", "", 1}, {static.KindTitle, "switch", "a/b", 0},
		{static.KindTitle, "switch", "", 0}, {static.KindBlob, "", "..", 0}, {"nothing", "", "", 0},
	} {
		if got, err := static.Layout(bad.kind, bad.platform, bad.ident, bad.page); err == nil {
			t.Errorf("%+v gave %q", bad, got)
		}
	}
}

// A library written then read gives the documents it was given, the way a server's would: its handshake,
// its pages and files, what is missing, the homebrew to update, the chunk indexes, a download.
func TestRoundTrip(t *testing.T) {
	out, src := export(t, 0)
	ctx := context.Background()
	check := func(t *testing.T, lib *static.Library) {
		hello, err := lib.Handshake(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if hello.Static == nil || hello.Static.Generated != "2026-12-04T12:00:00Z" || hello.Static.PageSize != 100 || hello.Base != "." ||
			hello.Account.State != "anonymous" || !slices.Equal(hello.Account.Scopes, []string{"library", "cheats"}) ||
			!slices.Equal(hello.Platforms, []string{"android", "switch"}) {
			t.Fatalf("the handshake: %+v", hello)
		}
		for _, f := range static.NotStatic {
			if hello.Features[f] != 0 {
				t.Errorf("%s is offered by a static library", f)
			}
		}
		if hello.Features["library"] != 1 || hello.Features["cheats"] != 1 || hello.Features["deltas"] != 1 {
			t.Errorf("features: %v", hello.Features)
		}

		var apps []lantern.App
		for a, err := range lib.Apps(ctx, "switch") {
			if err != nil {
				t.Fatal(err)
			}
			apps = append(apps, *a)
		}
		if len(apps) != 10 {
			t.Fatalf("%d apps of the Switch", len(apps))
		}
		var names []string
		for _, a := range apps {
			if !static.RelativeOK(a.File) || !strings.HasPrefix(a.File, "v1/blobs/sha256/") {
				t.Errorf("an app's file: %q", a.File)
			}
			names = append(names, *a.Name)
		}
		if !slices.Contains(names[:len(names)-1], "Éclat du Verger") { // by § 2.3's canonical caseless match, not after z
			t.Errorf("names: %v", names)
		}
		if !slices.IsSortedFunc(names, func(a, b string) int { return strings.Compare(fold.Caseless(a), fold.Caseless(b)) }) {
			t.Errorf("not sorted by name: %v", names)
		}

		var android int
		for range lib.Apps(ctx, "android") {
			android++
		}
		if android != 1 {
			t.Errorf("%d apps of Android", android)
		}
		for range lib.Apps(ctx, "nintendo-64") { // a platform it does not list: nothing, not an error
			t.Error("an app of a platform the library does not list")
		}

		// what is missing, computed from the pages as lantern.Missing computes it from the apps
		installed := []lantern.InstalledApp{{AppID: "0100AB1200010000", VersionCode: 0}}
		got, err := lib.Missing(ctx, "switch", installed, []string{"update", "dlc"}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		want := lantern.Missing(apps, "switch", installed, []string{"update", "dlc"}, nil, nil)
		if len(got) == 0 || len(got) != len(want) {
			t.Fatalf("missing: %d, want %d", len(got), len(want))
		}
		if _, err := lib.Missing(ctx, "switch", installed, []string{"everything"}, nil, nil); err == nil {
			t.Error("a want that is not base, update or dlc")
		}

		titles := 0
		for ti, err := range lib.Titles(ctx, "switch") {
			if err != nil {
				t.Fatal(err)
			}
			titles++
			if ti.Schema != nil {
				t.Errorf("a title of a page has a schema: %+v", ti)
			}
		}
		if titles != 4 { // two given, two made from their apps
			t.Errorf("%d titles of the Switch", titles)
		}
		title, err := lib.Title(ctx, "switch", "0100CD3400020000")
		if err != nil || title.Name != "Copper Moth" || title.Icon == nil || title.Icon.External == nil || !*title.Icon.External {
			t.Fatalf("a title: %+v, %v", title, err)
		}
		if title.Banner != nil {
			t.Errorf("an image of the server's own origin is left out: %+v", title.Banner)
		}
		if _, err := lib.Title(ctx, "switch", "0100FFFF00000000"); !errors.Is(err, lantern.ErrNotFound) {
			t.Errorf("an unknown title: %v", err)
		}

		var entries []lantern.Homebrew
		for e, err := range lib.Homebrew(ctx, "switch") {
			if err != nil {
				t.Fatal(err)
			}
			entries = append(entries, *e)
		}
		if len(entries) != 2 || entries[0].Package.Manifest != nil {
			t.Fatalf("homebrew of a listing has no manifest: %+v", entries)
		}
		entry, err := lib.HomebrewEntry(ctx, "switch", "org.example.paperlamp")
		if err != nil || len(entry.Package.Manifest) != 2 || entry.Signature == nil {
			t.Fatalf("an entry: %+v, %v", entry, err)
		}
		if valid, signed := lantern.VerifySignature(entry, entry.Package); !valid || !signed {
			t.Error("the signature does not verify once read")
		}
		updates, err := lib.HomebrewUpdates(ctx, "switch", []lantern.InstalledHomebrew{{ID: "org.example.paperlamp", Build: 0}, {ID: "org.example.nightjar", Build: 1}})
		if err != nil || len(updates) != 1 || updates[0].ID != "org.example.paperlamp" {
			t.Errorf("updates: %+v, %v", updates, err)
		}

		sets, err := lib.Cheats(ctx, "switch", "0100AB1200010000")
		if err != nil || len(sets) != 2 {
			t.Fatalf("cheat sets: %v, %v", sets, err)
		}
		text, err := lib.CheatText(ctx, &sets[0])
		if err != nil || !strings.Contains(text, "[") {
			t.Errorf("a cheat set's text: %q, %v", text, err)
		}
		if none, err := lib.Cheats(ctx, "switch", "0100CD3400020000"); err != nil || len(none) != 0 {
			t.Errorf("a title without cheat sets: %v, %v", none, err)
		}

		// a file with a chunk index: the index is read, checked, and the file downloaded
		var chunked *lantern.App
		for i := range apps {
			if apps[i].Chunks != nil {
				chunked = &apps[i]
				break
			}
		}
		if chunked == nil {
			t.Fatal("no app with chunks")
		}
		list, err := lib.ChunkIndex(ctx, chunked.Chunks, chunked.SHA256, chunked.Size)
		if err != nil || list.Size != chunked.Size {
			t.Fatalf("a chunk index: %+v, %v", list, err)
		}
		if _, err := lib.ChunkIndex(ctx, chunked.Chunks, strings.Repeat("0", 64), chunked.Size); !errors.Is(err, lantern.ErrUnusableIndex) {
			t.Errorf("the index of another file: %v", err)
		}
		dest := filepath.Join(t.TempDir(), "app.bin")
		var last int64
		if err := lib.DownloadApp(ctx, chunked, dest, func(done, total int64) { last = done }); err != nil {
			t.Fatal(err)
		}
		if st, _ := os.Stat(dest); runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
			t.Errorf("an app downloaded with mode %o: it is the owner's alone", st.Mode().Perm())
		}
		if runtime.GOOS != "windows" {
			victim := filepath.Join(t.TempDir(), "victim")
			os.WriteFile(victim, []byte("keep"), 0o600)
			target := filepath.Join(t.TempDir(), "app2.bin")
			if err := os.Symlink(victim, target+".part"); err != nil {
				t.Fatal(err)
			}
			if err := lib.DownloadApp(ctx, chunked, target, nil); err == nil {
				t.Error("a download went through a symlinked .part")
			}
			if b, _ := os.ReadFile(victim); string(b) != "keep" {
				t.Error("the file behind the symlink was written")
			}
		}
		data, _ := os.ReadFile(dest)
		if int64(len(data)) != chunked.Size || last != chunked.Size || lantern.SHA256Hex(data) != chunked.SHA256 {
			t.Errorf("the downloaded file is not the app's: %d bytes", len(data))
		}
		if _, err := os.Stat(dest + ".part"); err == nil {
			t.Error("a .part file is left")
		}
		pkg := &entry.Package
		if err := lib.DownloadPackage(ctx, pkg, filepath.Join(t.TempDir(), "p.zip"), nil); err != nil {
			t.Error(err)
		}
	}
	t.Run("folder", func(t *testing.T) { check(t, open(t, out)) })
	t.Run("file URL", func(t *testing.T) { check(t, open(t, fileURL(out))) })
	t.Run("http", func(t *testing.T) {
		// a host that says another type and compresses what it serves: the client reads JSON anyway (L-21.3-1)
		web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				w.Header().Set("Content-Encoding", "gzip")
				gz := gzip.NewWriter(w)
				defer gz.Close()
				w = gzipWriter{w, gz}
			}
			http.FileServer(http.Dir(out)).ServeHTTP(w, r)
		}))
		defer web.Close()
		check(t, open(t, web.URL))
	})
	_ = src
}

type gzipWriter struct {
	http.ResponseWriter
	w io.Writer
}

func (g gzipWriter) Write(p []byte) (int, error) { return g.w.Write(p) }

// Pages are of the size asked for, chained by cursors "<n+1>", and the same library gives the same files.
func TestPagesAndDeterminism(t *testing.T) {
	src, err := demo.StaticSource(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	a, b := t.TempDir(), t.TempDir()
	for _, out := range []string{a, b} {
		if _, err := static.Export(out, src, static.ExportOptions{UID: demo.UID, Name: "Demo", PageSize: 3, Generated: when}); err != nil {
			t.Fatal(err)
		}
	}
	first := tree(t, a)
	if second := tree(t, b); !slices.Equal(keys(first), keys(second)) {
		t.Fatalf("not the same files")
	} else {
		for k, v := range first {
			if !bytes.Equal(v, second[k]) {
				t.Errorf("%s differs between two exports", k)
			}
		}
	}
	for _, rel := range []string{"v1/apps/switch/pages/1.json", "v1/apps/switch/pages/2.json", "v1/apps/switch/pages/3.json", "v1/apps/switch/pages/4.json"} {
		if _, ok := first[rel]; !ok {
			t.Errorf("no %s: 10 apps in pages of 3", rel)
		}
	}
	if _, ok := first["v1/apps/switch/pages/5.json"]; ok {
		t.Error("a page after the last")
	}
	if !strings.Contains(string(first["v1/apps/switch/pages/1.json"]), `"next":"2"`) || !strings.Contains(string(first["v1/apps/switch/pages/4.json"]), `"next":null`) {
		t.Error("the cursors are not \"<n+1>\", null on the last")
	}
	// a platform with nothing of a family has an empty first page
	if p := string(first["v1/homebrew/android/pages/1.json"]); !strings.Contains(p, `"items":[]`) || !strings.Contains(p, `"next":null`) {
		t.Errorf("an empty first page: %s", p)
	}
	lib := open(t, a)
	count := 0
	for _, err := range lib.Apps(context.Background(), "switch") {
		if err != nil {
			t.Fatal(err)
		}
		count++
	}
	if count != 10 {
		t.Errorf("%d apps read over four pages", count)
	}
	if _, err := static.Export(t.TempDir(), src, static.ExportOptions{UID: demo.UID, Name: "Demo", PageSize: 1001}); err == nil {
		t.Error("a page of 1001")
	}
}

func tree(t *testing.T, root string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(p)
		rel, _ := filepath.Rel(root, p)
		out[filepath.ToSlash(rel)] = raw
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func keys(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// An export replaces its own lantern.json and v1/, nothing else; it keeps the keys it does not know of the
// handshake it replaces; it never writes over a newer schema, nor over a v1/ that is not its own.
func TestExportKeepsAndRefuses(t *testing.T) {
	src, err := demo.StaticSource(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	opts := static.ExportOptions{UID: demo.UID, Name: "Demo", Generated: when}

	t.Run("keeps the rest of the folder and the unknown keys", func(t *testing.T) {
		out := t.TempDir()
		if _, err := static.Export(out, src, opts); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(out, "README.txt"), []byte("mine"), 0o644)
		os.WriteFile(filepath.Join(out, "v1", "stale"), []byte("x"), 0o644)
		hello, _ := os.ReadFile(filepath.Join(out, "lantern.json"))
		patched := strings.Replace(string(hello), `"static":`, `"future":{"a":1},"static":`, 1)
		os.WriteFile(filepath.Join(out, "lantern.json"), []byte(patched), 0o644)
		if _, err := static.Export(out, src, opts); err != nil {
			t.Fatal(err)
		}
		if raw, _ := os.ReadFile(filepath.Join(out, "README.txt")); string(raw) != "mine" {
			t.Error("a file beside the library was touched")
		}
		if _, err := os.Stat(filepath.Join(out, "v1", "stale")); err == nil {
			t.Error("a file of the earlier v1/ is left")
		}
		after, _ := os.ReadFile(filepath.Join(out, "lantern.json"))
		if !strings.Contains(string(after), `"future":{"a":1}`) {
			t.Errorf("the key it does not know was lost: %s", after)
		}
		if entries, _ := os.ReadDir(out); len(entries) != 3 { // lantern.json, v1, README.txt: no temporary left
			t.Errorf("%d entries", len(entries))
		}
	})
	t.Run("a newer schema is left as it is", func(t *testing.T) {
		out := t.TempDir()
		os.WriteFile(filepath.Join(out, "lantern.json"), []byte(`{"schema":2,"static":{}}`), 0o644)
		_, err := static.Export(out, src, opts)
		if !errors.Is(err, lantern.ErrNewerSchema) {
			t.Fatalf("got %v", err)
		}
		if _, err := os.Stat(filepath.Join(out, "v1")); err == nil {
			t.Error("something was written")
		}
	})
	t.Run("a v1 that is not an export's", func(t *testing.T) {
		out := t.TempDir()
		os.MkdirAll(filepath.Join(out, "v1"), 0o755)
		if _, err := static.Export(out, src, opts); !errors.Is(err, static.ErrNotAnExport) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("what it is given is wrong", func(t *testing.T) {
		for name, mod := range map[string]func(*static.Source, *static.ExportOptions){
			"a uid":   func(_ *static.Source, o *static.ExportOptions) { o.UID = "not-a-uid" },
			"no name": func(_ *static.Source, o *static.ExportOptions) { o.Name = "" },
			"a file that fails": func(s *static.Source, _ *static.ExportOptions) {
				s.File = func(string) (static.File, bool) { return static.File{}, false }
			},
			"a file of other bytes": func(s *static.Source, _ *static.ExportOptions) {
				real := s.File
				s.File = func(id string) (static.File, bool) {
					f, ok := real(id)
					if ok {
						sha, size := f.SHA256, f.Size
						f.Open = func() (io.ReadCloser, error) {
							return io.NopCloser(strings.NewReader(strings.Repeat("x", int(size)))), nil
						}
						f.SHA256 = sha
					}
					return f, ok
				}
			},
			"a platform": func(s *static.Source, _ *static.ExportOptions) {
				s.Titles = []lantern.Title{{Platform: "Bad Platform", TitleID: "x", Name: "x"}}
			},
		} {
			t.Run(name, func(t *testing.T) {
				s, o := src, opts
				mod(&s, &o)
				out := t.TempDir()
				if _, err := static.Export(out, s, o); err == nil {
					t.Fatal("exported")
				}
				if _, err := os.Stat(filepath.Join(out, "lantern.json")); err == nil {
					t.Error("a handshake is written for a library that failed")
				}
			})
		}
	})
}

// A library that is not what its documents say is refused, as a server's files would be.
func TestReadingHostileLibraries(t *testing.T) {
	ctx := context.Background()
	out, _ := export(t, 2)
	readAll := func(lib *static.Library) error {
		for _, err := range lib.Apps(ctx, "switch") {
			if err != nil {
				return err
			}
		}
		return nil
	}
	patch := func(t *testing.T, rel string, f func(string) string) string {
		t.Helper()
		dir := t.TempDir()
		copyTree(t, out, dir)
		raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(rel)), []byte(f(string(raw))), 0o644); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	t.Run("a handshake without static", func(t *testing.T) {
		dir := patch(t, "lantern.json", func(s string) string { return strings.Replace(s, `"static":`, `"nostatic":`, 1) })
		if _, err := open(t, dir).Handshake(ctx); !errors.Is(err, lantern.ErrUnexpectedResponse) {
			t.Errorf("got %v", err)
		}
	})
	t.Run("a handshake of a newer schema is absent", func(t *testing.T) {
		dir := patch(t, "lantern.json", func(s string) string { return strings.Replace(s, `"schema":1`, `"schema":2`, 1) })
		if _, err := open(t, dir).Handshake(ctx); !errors.Is(err, lantern.ErrNewerSchema) {
			t.Errorf("got %v", err)
		}
	})
	t.Run("a handshake without version 1", func(t *testing.T) {
		dir := patch(t, "lantern.json", func(s string) string { return strings.Replace(s, `"versions":[1]`, `"versions":[2]`, 1) })
		if _, err := open(t, dir).Handshake(ctx); err == nil {
			t.Error("read")
		}
	})
	t.Run("no lantern.json", func(t *testing.T) {
		if _, err := open(t, t.TempDir()).Handshake(ctx); !errors.Is(err, lantern.ErrNotFound) {
			t.Errorf("got %v", err)
		}
	})
	t.Run("a page of a newer schema", func(t *testing.T) {
		dir := patch(t, "v1/apps/switch/pages/1.json", func(s string) string { return strings.Replace(s, `"schema":1`, `"schema":2`, 1) })
		if err := readAll(open(t, dir)); !errors.Is(err, lantern.ErrNewerSchema) {
			t.Errorf("got %v", err)
		}
	})
	t.Run("a page with a field it does not know", func(t *testing.T) {
		dir := patch(t, "v1/apps/switch/pages/1.json", func(s string) string { return strings.Replace(s, `"total":`, `"future":true,"total":`, 1) })
		if err := readAll(open(t, dir)); err != nil {
			t.Errorf("got %v", err)
		}
	})
	t.Run("a next that is not the following page", func(t *testing.T) {
		dir := patch(t, "v1/apps/switch/pages/1.json", func(s string) string { return strings.Replace(s, `"next":"2"`, `"next":"7"`, 1) })
		if err := readAll(open(t, dir)); !errors.Is(err, lantern.ErrUnexpectedResponse) {
			t.Errorf("got %v", err)
		}
	})
	t.Run("a missing page", func(t *testing.T) {
		dir := t.TempDir()
		copyTree(t, out, dir)
		os.Remove(filepath.Join(dir, "v1", "apps", "switch", "pages", "2.json"))
		if err := readAll(open(t, dir)); !errors.Is(err, lantern.ErrNotFound) {
			t.Errorf("got %v", err)
		}
	})
	t.Run("an app's file that is not a path of the library", func(t *testing.T) {
		for _, bad := range []string{"/etc/passwd", "../x", "https://example.org/x", `v1\x`, "v1/blobs/x?y"} {
			lib := open(t, out)
			if _, err := lib.OpenFile(ctx, bad, 1, strings.Repeat("0", 64)); err == nil {
				t.Errorf("%q was opened", bad)
			}
			if _, err := lib.Where(bad); err == nil {
				t.Errorf("%q has a place", bad)
			}
		}
	})

	// the files an app points at
	lib := open(t, out)
	var app lantern.App
	for a, err := range lib.Apps(ctx, "switch") {
		if err != nil {
			t.Fatal(err)
		}
		if a.Size > 100 {
			app = *a
			break
		}
	}
	blob := filepath.Join(out, filepath.FromSlash(app.File))
	original, _ := os.ReadFile(blob)
	swap := func(t *testing.T, data []byte) *static.Library {
		dir := t.TempDir()
		copyTree(t, out, dir)
		os.WriteFile(filepath.Join(dir, filepath.FromSlash(app.File)), data, 0o644)
		return open(t, dir)
	}
	for name, data := range map[string][]byte{
		"a file of other bytes": bytes.Repeat([]byte{1}, len(original)),
		"a file that is short":  original[:len(original)-1],
		"a file that is long":   append(slices.Clone(original), 0),
		"an empty file":         {},
	} {
		t.Run(name, func(t *testing.T) {
			l := swap(t, data)
			dest := filepath.Join(t.TempDir(), "x")
			err := l.DownloadApp(ctx, &app, dest, nil)
			if !errors.Is(err, lantern.ErrIntegrity) {
				t.Fatalf("got %v", err)
			}
			for _, f := range []string{dest, dest + ".part"} {
				if _, err := os.Stat(f); err == nil {
					t.Errorf("%s is kept", f)
				}
			}
		})
	}
	t.Run("a file that is not there", func(t *testing.T) {
		dir := t.TempDir()
		copyTree(t, out, dir)
		os.Remove(filepath.Join(dir, filepath.FromSlash(app.File)))
		if err := open(t, dir).DownloadApp(ctx, &app, filepath.Join(t.TempDir(), "x"), nil); !errors.Is(err, lantern.ErrNotFound) {
			t.Errorf("got %v", err)
		}
	})
	t.Run("a cheat set's text of other bytes", func(t *testing.T) {
		dir := t.TempDir()
		copyTree(t, out, dir)
		sets, _ := lib.Cheats(ctx, "switch", "0100AB1200010000")
		os.WriteFile(filepath.Join(dir, "v1", "cheats", sets[0].ID+".txt"), []byte("[Other]\n"), 0o644)
		if _, err := open(t, dir).CheatText(ctx, &sets[0]); !errors.Is(err, lantern.ErrIntegrity) {
			t.Errorf("got %v", err)
		}
	})
	t.Run("a chunk index that is not the one the document gives", func(t *testing.T) {
		var chunked lantern.App
		for a, err := range lib.Apps(ctx, "switch") {
			if err != nil {
				t.Fatal(err)
			}
			if a.Chunks != nil {
				chunked = *a
				break
			}
		}
		dir := t.TempDir()
		copyTree(t, out, dir)
		raw, _ := os.ReadFile(filepath.Join(dir, filepath.FromSlash(chunked.Chunks.URL)))
		os.WriteFile(filepath.Join(dir, filepath.FromSlash(chunked.Chunks.URL)), bytes.Replace(raw, []byte(`"schema":1`), []byte(`"schema":9`), 1), 0o644)
		if _, err := open(t, dir).ChunkIndex(ctx, chunked.Chunks, chunked.SHA256, chunked.Size); !errors.Is(err, lantern.ErrUnusableIndex) {
			t.Errorf("got %v", err)
		}
		os.Remove(filepath.Join(dir, filepath.FromSlash(chunked.Chunks.URL)))
		if _, err := open(t, dir).ChunkIndex(ctx, chunked.Chunks, chunked.SHA256, chunked.Size); !errors.Is(err, lantern.ErrUnusableIndex) {
			t.Errorf("an index that is not there: %v", err)
		}
	})
	t.Run("a symbolic link out of the folder", func(t *testing.T) {
		dir := t.TempDir()
		copyTree(t, out, dir)
		secret := filepath.Join(t.TempDir(), "secret.json")
		os.WriteFile(secret, []byte(`{"schema":1}`), 0o644)
		os.Remove(filepath.Join(dir, "v1", "apps", "switch", "pages", "1.json"))
		if err := os.Symlink(secret, filepath.Join(dir, "v1", "apps", "switch", "pages", "1.json")); err != nil {
			t.Skip("no symbolic links here:", err)
		}
		if err := readAll(open(t, dir)); err == nil {
			t.Error("a link out of the folder was followed")
		}
	})
}

func copyTree(t *testing.T, from, to string) {
	t.Helper()
	for rel, raw := range tree(t, from) {
		target := filepath.Join(to, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// Over HTTP: plain HTTP only to loopback (SPEC.md § 2), redirects over HTTPS only, no credential sent, an
// error status is not a document.
func TestReadingOverHTTP(t *testing.T) {
	ctx := context.Background()
	if _, err := static.Open("http://library.example.org/", static.Options{}); !errors.Is(err, lantern.ErrInsecureTransport) {
		t.Errorf("plain HTTP to a host: %v", err)
	}
	if _, err := static.Open("https://library.example.org/library", static.Options{}); err != nil {
		t.Errorf("an HTTPS address: %v", err)
	}
	out, _ := export(t, 0)
	var seen []string
	var auth string
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.Path)
		auth += r.Header.Get("Authorization") + r.Header.Get("Cookie")
		switch {
		case r.URL.Path == "/moved/lantern.json":
			http.Redirect(w, r, "http://library.example.org/lantern.json", http.StatusFound)
		case r.URL.Path == "/broken/lantern.json":
			http.Error(w, "no", http.StatusInternalServerError)
		case strings.HasPrefix(r.URL.Path, "/lib/"):
			http.StripPrefix("/lib", http.FileServer(http.Dir(out))).ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer web.Close()
	lib := open(t, web.URL+"/lib")
	if _, err := lib.Handshake(ctx); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(seen, "/lib/lantern.json") || auth != "" {
		t.Errorf("seen %v, credentials %q", seen, auth)
	}
	if _, err := open(t, web.URL+"/moved").Handshake(ctx); !errors.Is(err, lantern.ErrInsecureTransport) {
		t.Errorf("a redirect to plain HTTP: %v", err)
	}
	if _, err := open(t, web.URL+"/broken").Handshake(ctx); !errors.Is(err, lantern.ErrUnexpectedResponse) {
		t.Errorf("a 500: %v", err)
	}
	if _, err := open(t, web.URL+"/elsewhere").Handshake(ctx); !errors.Is(err, lantern.ErrNotFound) {
		t.Errorf("a 404: %v", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := lib.Handshake(cancelled); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled read: %v", err)
	}
}

// fileURL is the file:// URL of a folder: C:\x is file:///C:/x on Windows, /x is file:///x elsewhere.
func fileURL(dir string) string {
	p := filepath.ToSlash(dir)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return "file://" + p
}
