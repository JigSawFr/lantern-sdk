// SPDX-License-Identifier: MIT

package static

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// MaxZipFile bounds one file of an archive MakePackage reads, in bytes.
const MaxZipFile = 1 << 30

// MakePackage is a homebrew package from its file's bytes (SPEC.md § 8.2), and the file to serve: an
// archive's manifest read from it (each of its files at "/" + its name), a single file's path given by
// the platform's profile (Annex A), none for a format the platform's installer installs (whose
// manifest is empty). Only an archive carries `manifest`. Its `file` is the file's SHA-256: the id a
// Source's File finds it by.
func MakePackage(data []byte, format, platform, homebrewID, fileName string, arch []string) (lantern.Package, File, error) {
	f := FileOfBytes(data)
	p := lantern.Package{Format: format, File: f.SHA256, Size: f.Size, SHA256: f.SHA256, Arch: arch}
	if format == "zip" {
		manifest, err := ZipManifest(data)
		if err != nil {
			return p, f, err
		}
		p.Manifest, p.ManifestSHA256 = manifest, lantern.ManifestSHA256(manifest)
		return p, f, nil
	}
	var manifest []lantern.ManifestEntry
	if prof := lantern.ProfileOf(platform); prof != nil {
		if place, ok := prof.HomebrewFormats[format]; ok && place != lantern.FormatArchive && place != lantern.FormatSystem {
			target := strings.NewReplacer("{id}", homebrewID, "{file}", fileName).Replace(place)
			p.Path = &target
			manifest = []lantern.ManifestEntry{{Path: target, Size: f.Size, SHA256: f.SHA256}}
		}
	}
	p.ManifestSHA256 = lantern.ManifestSHA256(manifest)
	return p, f, nil
}

// ZipManifest is an archive's manifest (SPEC.md § 8.2): each of its files at "/" + its name, in the
// archive's order; its directories are left out.
func ZipManifest(data []byte) ([]lantern.ManifestEntry, error) {
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("static: not a zip archive: %w", err)
	}
	out := []lantern.ManifestEntry{}
	for _, f := range z.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if f.UncompressedSize64 > MaxZipFile {
			return nil, fmt.Errorf("static: %s: above %d bytes", clip(f.Name, 80), MaxZipFile)
		}
		r, err := f.Open()
		if err != nil {
			return nil, err
		}
		h := lantern.NewSha256()
		_, err = io.Copy(h, io.LimitReader(r, MaxZipFile+1))
		r.Close()
		if err != nil {
			return nil, err
		}
		if h.Size() != int64(f.UncompressedSize64) {
			return nil, fmt.Errorf("static: %s: not the size its archive says", clip(f.Name, 80))
		}
		out = append(out, lantern.ManifestEntry{Path: "/" + f.Name, Size: h.Size(), SHA256: h.Hex()})
	}
	return out, nil
}

// MetadataFile is the metadata file of a folder, by default.
const MetadataFile = "lantern-static.json"

// ErrMetadata is a metadata file the generator cannot build from: it writes nothing.
var ErrMetadata = errors.New("static: a metadata file the generator cannot build from")

// Metadata describes a folder of files as a library (`schema` 1), for FromFolder and the lantern-static
// command:
//
//	{"schema": 1, "name": "Lea's library", "uid": "…", "language": "en",
//	 "apps": [{"path": "games/frostline.nsz", "platform": "switch", "title_id": "0100ABCD00010000",
//	           "app_id": "0100ABCD00010000", "type": "base", "version_code": 0, "name": "Frostline Tales",
//	           "format": "nsz", "mirrors": ["https://…"], "requires": ["fs-compression"],
//	           "includes": [{"app_id": "0100ABCD00010800", "version_code": 65536}]}],
//	 "titles": [{…a title, as SPEC.md § 7.1 gives it…}],
//	 "homebrew": [{"path": "homebrew/paperlamp.zip", "format": "zip", "arch": ["aarch64"],
//	               "entry": {…a homebrew entry, § 8.1, without its package…}}],
//	 "cheats": [{"platform": "switch", "title_id": "0100ABCD00010000", "build_id": "…",
//	             "source": "Lea", "path": "cheats/frostline.txt"}]}
//
// The fields it does not know are skipped. Every `path` is relative to the folder.
type Metadata struct {
	Schema   int64  `json:"schema"`
	Name     string `json:"name"`
	UID      string `json:"uid"`
	Language string `json:"language"`

	Apps     []AppMeta       `json:"apps"`
	Titles   []lantern.Title `json:"titles"`
	Homebrew []HomebrewMeta  `json:"homebrew"`
	Cheats   []CheatMeta     `json:"cheats"`
}

// AppMeta is an app of the folder.
type AppMeta struct {
	Path        string                `json:"path"`
	Platform    string                `json:"platform"`
	TitleID     string                `json:"title_id"`
	AppID       string                `json:"app_id"`
	Type        string                `json:"type"`
	VersionCode int64                 `json:"version_code"`
	Name        string                `json:"name"`
	Format      string                `json:"format"`
	VersionName *string               `json:"version_name"`
	Added       *string               `json:"added"`
	Mirrors     []string              `json:"mirrors"`
	Requires    []string              `json:"requires"`
	Includes    []lantern.AppIncludes `json:"includes"`
}

// HomebrewMeta is a homebrew package of the folder, and the entry it belongs to (without its package).
type HomebrewMeta struct {
	Path   string          `json:"path"`
	Format string          `json:"format"`
	Arch   []string        `json:"arch"`
	Entry  json.RawMessage `json:"entry"`
}

// CheatMeta is a cheat set's text in the folder.
type CheatMeta struct {
	Platform string  `json:"platform"`
	TitleID  string  `json:"title_id"`
	BuildID  *string `json:"build_id"`
	Source   string  `json:"source"`
	Path     string  `json:"path"`
	Note     *string `json:"note"`
	Updated  *string `json:"updated"`
}

// ReadMetadata reads a metadata file: ErrMetadata when it is absent, not JSON, without an integer
// `schema`, or of a newer one (read as absent: nothing is written then, so that an earlier export stays
// as it was).
func ReadMetadata(file string) (*Metadata, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s: no metadata file", ErrMetadata, file)
		}
		return nil, err
	}
	value, err := lantern.LoadJSON(raw, lantern.LoadOptions{Where: file})
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrMetadata, file, err)
	}
	schema, err := lantern.SchemaOf(value, file)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: a metadata file is an object with an integer schema", ErrMetadata, file)
	}
	if schema > lantern.Schema {
		return nil, fmt.Errorf("%w: %s: schema %d, newer than this generator reads: nothing written", ErrMetadata, file, schema)
	}
	var m Metadata
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrMetadata, file, err)
	}
	return &m, nil
}

// FromFolder is the Source of the files of folder that m describes. Every file is hashed; an app's or a
// cheat set's id comes from what it is (the same files give the same ids, so the same pages), and an
// app has no `added` unless the metadata gives one. Homebrew is read whole into memory, for its manifest.
func FromFolder(folder string, m *Metadata) (Source, error) {
	root, err := os.OpenRoot(folder)
	if err != nil {
		return Source{}, err
	}
	// The root is not kept open beyond the build: each file is read through its path under it.
	defer root.Close()
	absolute, err := filepath.Abs(folder)
	if err != nil {
		return Source{}, err
	}
	fail := func(format string, args ...any) (Source, error) {
		return Source{}, fmt.Errorf("%w: %s", ErrMetadata, fmt.Sprintf(format, args...))
	}
	rels := map[string]string{} // the path each file was checked at, below the root: read through it, never by its full path
	fileOf := func(rel any, what string) (string, error) {
		s, _ := rel.(string)
		if !RelativeOK(s) {
			return "", fmt.Errorf("%s: %q is not a path relative to %s", what, clip(s, 80), folder)
		}
		info, err := root.Stat(filepath.FromSlash(s))
		if err != nil || !info.Mode().IsRegular() {
			return "", fmt.Errorf("%s: %s is not a file", what, filepath.Join(absolute, filepath.FromSlash(s)))
		}
		full := filepath.Join(absolute, filepath.FromSlash(s))
		rels[full] = filepath.FromSlash(s)
		return full, nil
	}
	src := Source{Titles: m.Titles}
	files := map[string]File{}
	texts := map[string]File{}
	taken := map[string]bool{}
	for i, a := range m.Apps {
		where := fmt.Sprintf("apps[%d]", i)
		full, err := fileOf(a.Path, where)
		if err != nil {
			return fail("%v", err)
		}
		f, err := fileInRoot(root, folder, filepath.ToSlash(rels[full]))
		if err != nil {
			return Source{}, err
		}
		app := lantern.App{
			Platform: a.Platform, TitleID: a.TitleID, AppID: a.AppID, Type: a.Type, VersionCode: a.VersionCode,
			Format: a.Format, VersionName: a.VersionName, Added: a.Added, Requires: a.Requires, Includes: a.Includes,
			Size: f.Size, SHA256: f.SHA256, File: f.SHA256,
		}
		if a.Name != "" {
			app.Name = &a.Name
		}
		for _, mirror := range a.Mirrors {
			app.Mirrors = append(app.Mirrors, lantern.Mirror{URL: mirror})
		}
		app.ID = "a_" + opaque(9, a.Platform, a.AppID, strconv.FormatInt(a.VersionCode, 10), f.SHA256)
		if taken[app.ID] {
			return fail("%s: the same app and file as another", where)
		}
		taken[app.ID] = true
		files[f.SHA256] = f
		src.Apps = append(src.Apps, app)
	}
	for i, h := range m.Homebrew {
		where := fmt.Sprintf("homebrew[%d]", i)
		full, err := fileOf(h.Path, where)
		if err != nil {
			return fail("%v", err)
		}
		data, err := readInRoot(root, rels[full])
		if err != nil {
			return Source{}, err
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(h.Entry, &fields) != nil || fields == nil {
			return fail("%s: entry is a homebrew entry, without its package", where)
		}
		var id, platform string
		_ = json.Unmarshal(fields["id"], &id)
		_ = json.Unmarshal(fields["platform"], &platform)
		pkg, f, err := MakePackage(data, h.Format, platform, id, path.Base(filepath.ToSlash(h.Path)), h.Arch)
		if err != nil {
			return fail("%s: %v", where, err)
		}
		packageJSON, err := pkg.MarshalJSON()
		if err != nil {
			return Source{}, err
		}
		fields["package"] = packageJSON
		whole, err := json.Marshal(fields)
		if err != nil {
			return Source{}, err
		}
		var entry lantern.Homebrew
		if err := entry.UnmarshalJSON(whole); err != nil {
			return fail("%s: %v", where, err)
		}
		files[f.SHA256] = f
		src.Homebrew = append(src.Homebrew, entry)
	}
	for i, c := range m.Cheats {
		where := fmt.Sprintf("cheats[%d]", i)
		full, err := fileOf(c.Path, where)
		if err != nil {
			return fail("%v", err)
		}
		data, err := readInRoot(root, rels[full])
		if err != nil {
			return Source{}, err
		}
		if !utf8.Valid(data) || len(data) > lantern.MaxCheatSet {
			return fail("%s: a cheat set is UTF-8 text of %d bytes at most", where, lantern.MaxCheatSet)
		}
		f := FileOfBytes(data)
		source := c.Source
		if source == "" {
			source = "unknown"
		}
		set := lantern.CheatSet{
			Platform: c.Platform, TitleID: c.TitleID, BuildID: c.BuildID, Source: &source, Note: c.Note, Updated: c.Updated,
			Size: f.Size, SHA256: f.SHA256,
		}
		build := ""
		if c.BuildID != nil {
			build = *c.BuildID
		}
		set.ID = "cs_" + opaque(6, c.Platform, c.TitleID, build, source, f.SHA256)
		texts[set.ID] = f
		src.Cheats = append(src.Cheats, set)
	}
	src.File = func(id string) (File, bool) { f, ok := files[id]; return f, ok }
	src.CheatFile = func(id string) (File, bool) { f, ok := texts[id]; return f, ok }
	return src, nil
}

// opaque is n bytes of what the parts hash to, in base64url: an id that comes from what it names.
func opaque(n int, parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return base64.RawURLEncoding.EncodeToString(sum[:n])
}

// fileInRoot is the file at rel below root, hashed through the root: a link that was planted since it was
// checked does not lead out of the folder. Its Open goes through a new root over folder, for the same reason
// when the export copies it.
func fileInRoot(root *os.Root, folder, rel string) (File, error) {
	rel = filepath.FromSlash(rel)
	in, err := root.Open(rel)
	if err != nil {
		return File{}, err
	}
	defer in.Close()
	h, err := lantern.SHA256Reader(in)
	if err != nil {
		return File{}, err
	}
	open := func() (io.ReadCloser, error) {
		r, err := os.OpenRoot(folder)
		if err != nil {
			return nil, err
		}
		defer r.Close()
		return r.Open(rel)
	}
	return File{Size: h.Size(), SHA256: h.Hex(), Open: open}, nil
}

// readInRoot is the whole file at rel below root, read through the root.
func readInRoot(root *os.Root, rel string) ([]byte, error) {
	in, err := root.Open(filepath.FromSlash(rel))
	if err != nil {
		return nil, err
	}
	defer in.Close()
	return io.ReadAll(in)
}
