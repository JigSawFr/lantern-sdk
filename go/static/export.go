// SPDX-License-Identifier: MIT

package static

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"

	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/fold"
	"github.com/boreale-labs/lantern-sdk/go/internal/fsx"
	"github.com/boreale-labs/lantern-sdk/go/schema"
)

// File is a file the library holds, which an export copies: its size and SHA-256 are known beforehand
// (the library hashed it before listing it, L-6.1-1), and Open gives its bytes.
type File struct {
	Size   int64
	SHA256 string // lower-case hex
	Open   func() (io.ReadCloser, error)
}

// FileOfBytes is a file held in memory.
func FileOfBytes(data []byte) File {
	sum := sha256.Sum256(data)
	return File{
		Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:]),
		Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil },
	}
}

// FileOfPath is the file at path, hashed now.
func FileOfPath(path string) (File, error) {
	f, err := os.Open(path)
	if err != nil {
		return File{}, err
	}
	defer f.Close()
	h, err := lantern.SHA256Reader(f)
	if err != nil {
		return File{}, err
	}
	return File{Size: h.Size(), SHA256: h.Hex(), Open: func() (io.ReadCloser, error) { return os.Open(path) }}, nil
}

// Source is a library to write as a static one: its documents, as a server lists them (SPEC.md § 6.1,
// § 7.1, § 8.1, § 10), and a way to get the files they point at. An export never changes what it is given.
type Source struct {
	Apps     []lantern.App
	Titles   []lantern.Title
	Homebrew []lantern.Homebrew // each with its package(s), manifests included
	Cheats   []lantern.CheatSet

	// File gives the file of an app or of a package by the id its `file` ends with (the part after the
	// last "/"); false for one the library does not have. Its size and SHA-256 are the document's.
	File func(id string) (File, bool)
	// CheatFile gives a cheat set's text by the set's id.
	CheatFile func(id string) (File, bool)
	// ChunkIndex, when not nil, gives the chunk index (SPEC.md § 22.1, canonical JSON) of the file of this
	// SHA-256: an app or package that has one gets `chunks`, and the index is written (`deltas`).
	// BuildChunkIndex makes one from a file's bytes.
	ChunkIndex func(sha256 string) ([]byte, bool)
}

// ExportOptions describe the library an export writes.
type ExportOptions struct {
	UID  string // required: its uid, which never changes (lantern.NewUID makes one)
	Name string // required: the library's name
	// PageSize is the size of a page, 1 to 1000 (DefaultPageSize when 0).
	PageSize int
	// Language is the language of its texts (SPEC.md § 2.2); "en" when empty.
	Language string
	// Software is the handshake's `software`; this SDK's when nil.
	Software *lantern.Software
	// Platforms lists the platforms to write, sorted; every platform the source has when nil.
	Platforms []string
	// Generated is when its files were written (SPEC.md § 21.2); now when zero.
	Generated time.Time
}

// Summary is what an export wrote.
type Summary struct {
	Documents int // the JSON documents, lantern.json included
	Files     int // apps' and packages' files, and cheat texts
	Indexes   int // chunk indexes
	Made      int // titles made from apps whose title the source did not give
	Platforms []string
}

// ErrNotAnExport is an output folder whose v1/ is not an earlier export's (no static lantern.json
// beside it): it is left as it is.
var ErrNotAnExport = errors.New("static: the folder has a v1/ that is not an earlier export's")

// Export writes src as a static library into the folder out (SPEC.md § 21). It replaces the lantern.json
// and the v1/ of an earlier export, and nothing else of out; the same library gives the same pages. It
// never writes over a lantern.json of a newer schema (errors.Is(err, lantern.ErrNewerSchema), nothing
// written), and keeps the keys it does not know of the one it replaces. Every document written is
// checked against its schema, and every file copied against its SHA-256, as a reader will.
func Export(out string, src Source, opts ExportOptions) (*Summary, error) {
	if !lantern.IsValidUID(opts.UID) {
		return nil, fmt.Errorf("static: %q is not a uid", clip(opts.UID, 80))
	}
	if opts.Name == "" || len(opts.Name) > lantern.MaxName {
		return nil, fmt.Errorf("static: a library has a name of 1 to %d bytes", lantern.MaxName)
	}
	size := opts.PageSize
	if size == 0 {
		size = DefaultPageSize
	}
	if size < 1 || size > MaxPageSize {
		return nil, fmt.Errorf("static: page_size is 1 to %d (SPEC.md § 21.2)", MaxPageSize)
	}
	language := opts.Language
	if language == "" {
		language = "en"
	}
	previous, err := earlier(out)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(out, "v1")); err == nil && previous == nil {
		return nil, fmt.Errorf("%w: %s", ErrNotAnExport, filepath.Join(out, "v1"))
	}
	w := &writer{src: src, size: size, docs: map[string][]byte{}, blobs: map[string]File{}, texts: map[string]File{}, indexes: map[string][]byte{}}
	platforms, err := w.build(opts.Platforms)
	if err != nil {
		return nil, err
	}
	when := opts.Generated
	if when.IsZero() {
		when = time.Now()
	}
	hello := w.handshake(opts, platforms, language, when.UTC().Format("2006-01-02T15:04:05Z"), previous)
	rawHello, err := w.dump("handshake", hello)
	if err != nil {
		return nil, err
	}
	// Written: v1/ whole, then lantern.json last, so that a reader never sees a handshake without its
	// pages.
	if err := os.MkdirAll(out, 0o755); err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(out, ".v1-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	put := func(rel string, data []byte) error {
		target := filepath.Join(tmp, filepath.FromSlash(strings.TrimPrefix(rel, "v1/")))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		return writeSynced(target, data)
	}
	for _, rel := range sortedKeys(w.docs) {
		if err := put(rel, w.docs[rel]); err != nil {
			return nil, err
		}
	}
	for _, sha := range sortedKeys(w.indexes) {
		rel, _ := Layout(KindChunks, "", sha, 0)
		if err := put(rel, w.indexes[sha]); err != nil { // its bytes as kept: those whose size and SHA-256 `chunks` gives
			return nil, err
		}
	}
	for _, sha := range sortedKeys(w.blobs) {
		rel, _ := Layout(KindBlob, "", sha, 0)
		if err := copyFile(w.blobs[sha], filepath.Join(tmp, filepath.FromSlash(strings.TrimPrefix(rel, "v1/")))); err != nil {
			return nil, err
		}
	}
	for _, id := range sortedKeys(w.texts) {
		rel, _ := Layout(KindCheat, "", id, 0)
		if err := copyFile(w.texts[id], filepath.Join(tmp, filepath.FromSlash(strings.TrimPrefix(rel, "v1/")))); err != nil {
			return nil, err
		}
	}
	tree := filepath.Join(out, "v1")
	// The earlier tree is set aside, not erased first: if the new one cannot take its place, it is put back.
	aside := ""
	if _, err := os.Lstat(tree); err == nil {
		aside = tmp + ".old"
		if err := os.Rename(tree, aside); err != nil {
			return nil, err
		}
		defer os.RemoveAll(aside)
	}
	if err := os.Rename(tmp, tree); err != nil {
		if aside != "" {
			_ = os.Rename(aside, tree)
		}
		return nil, err
	}
	if err := os.Chmod(tree, 0o755); err != nil {
		return nil, err
	}
	// A temporary file with a name nobody can guess, synced, then renamed: a reader sees the old
	// handshake or the new one, never half of it. 0o644: the tree is meant to be served.
	if err := fsx.WriteFile(filepath.Join(out, HandshakeFile), rawHello, 0o644); err != nil {
		return nil, err
	}
	return &Summary{Documents: len(w.docs) + 1, Files: len(w.blobs) + len(w.texts), Indexes: len(w.indexes), Made: w.made, Platforms: platforms}, nil
}

// earlier is the lantern.json an earlier export left, nil when there is none (or it is not a static
// library's); lantern.ErrNewerSchema when it is of a newer schema than this SDK reads.
func earlier(out string) (*lantern.Handshake, error) {
	file := filepath.Join(out, HandshakeFile)
	raw, err := os.ReadFile(file)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	value, err := lantern.LoadJSON(raw, lantern.LoadOptions{Where: HandshakeFile})
	if err != nil {
		return nil, nil
	}
	n, err := lantern.SchemaOf(value, HandshakeFile)
	if err != nil {
		return nil, nil
	}
	if n > lantern.Schema {
		return nil, &lantern.NewerSchemaError{What: file, Schema: n}
	}
	h := new(lantern.Handshake)
	if err := h.UnmarshalJSON(raw); err != nil || h.Static == nil {
		return nil, nil
	}
	return h, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// writeSynced writes a file of the new tree, which nothing else uses yet, and syncs it.
func writeSynced(target string, data []byte) error {
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = out.Write(data)
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}

// copyFile copies f to target and checks it again, as a reader will: a file copied wrong is never served.
func copyFile(f File, target string) error {
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	in, err := f.Open()
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_TRUNC, 0o644) // the tree is new: nothing to follow
	if err != nil {
		return err
	}
	h := lantern.NewSha256()
	_, err = io.Copy(io.MultiWriter(out, h), in)
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(target)
		return err
	}
	if h.Hex() != f.SHA256 || h.Size() != f.Size {
		os.Remove(target)
		return fmt.Errorf("%w: %s: not the file of its SHA-256 once copied", lantern.ErrIntegrity, filepath.Base(target))
	}
	return nil
}

// writer holds what an export has built: the documents by their path, and the files to copy.
type writer struct {
	src     Source
	size    int
	docs    map[string][]byte // by path, v1/ included
	blobs   map[string]File   // by SHA-256
	texts   map[string]File   // by cheat set id
	indexes map[string][]byte // by the file's SHA-256
	cheats  bool
	made    int // titles made from apps
}

// dump is a document as written: compact JSON, valid against its schema (an empty name: no check).
func (w *writer) dump(name string, doc any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	raw := bytes.TrimRight(b.Bytes(), "\n")
	if name != "" {
		value, err := lantern.LoadJSON(raw, lantern.LoadOptions{Where: name})
		if err != nil {
			return nil, fmt.Errorf("static: a %s that breaks the limits: %w", name, err)
		}
		problems, err := schema.Validate(name, value)
		if err != nil {
			return nil, err
		}
		if len(problems) > 0 {
			return nil, fmt.Errorf("static: a %s that breaks its schema: %s", name, problems[0])
		}
	}
	return raw, nil
}

func (w *writer) put(rel string, name string, doc any) error {
	raw, err := w.dump(name, doc)
	if err != nil {
		return fmt.Errorf("%s: %w", rel, err)
	}
	w.docs[rel] = raw
	return nil
}

// copyOf is a deep copy of a document, which an export may then change.
func copyOf[T any, P interface {
	*T
	json.Unmarshaler
	json.Marshaler
}](v T) (T, error) {
	raw, err := P(&v).MarshalJSON()
	if err != nil {
		return v, err
	}
	var out T
	err = P(&out).UnmarshalJSON(raw)
	return out, err
}

func lastPart(p string) string { return p[strings.LastIndexByte(p, '/')+1:] }

// blob makes a file of the library a path (L-21.1-2) and keeps it to copy.
func (w *writer) blob(file string, sha string, size int64) (string, error) {
	var f File
	ok := false
	if w.src.File != nil {
		f, ok = w.src.File(lastPart(strings.TrimRight(file, "/")))
	}
	if !ok || f.SHA256 != sha || f.Size != size || f.Open == nil {
		return "", fmt.Errorf("static: %s: no file of this size and SHA-256 in the library", clip(file, 200))
	}
	w.blobs[sha] = f
	return Layout(KindBlob, "", sha, 0)
}

// chunked gives a file the chunk index the library holds for it, written beside it (SPEC.md § 22.1).
func (w *writer) chunked(sha string, size int64) (*lantern.ChunksRef, error) {
	if w.src.ChunkIndex == nil {
		return nil, nil
	}
	raw, ok := w.src.ChunkIndex(sha)
	if !ok {
		return nil, nil
	}
	rel, err := Layout(KindChunks, "", sha, 0)
	if err != nil {
		return nil, err
	}
	ref := lantern.ChunksRefFor(rel, raw)
	if _, err := lantern.ReadChunkIndex(raw, &ref, sha, size); err != nil {
		return nil, fmt.Errorf("static: the chunk index of %s: %w", sha, err)
	}
	w.indexes[sha] = raw
	return &ref, nil
}

// image is an image a static library can point at (L-21.1-2): a path relative to the root as it is; an
// absolute address of elsewhere marked external; any other (a path from /, on the server's own origin) is
// left out, for the library does not hold it.
func image(img *lantern.Image) *lantern.Image {
	if img == nil {
		return nil
	}
	if (img.External != nil && *img.External) || RelativeOK(img.URL) {
		return img
	}
	if u, err := url.Parse(img.URL); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
		yes := true
		img.External = &yes
		return img
	}
	return nil
}

func images(list []lantern.Image) []lantern.Image {
	var out []lantern.Image
	for i := range list {
		if kept := image(&list[i]); kept != nil {
			out = append(out, *kept)
		}
	}
	return out
}

// writePages writes a listing as its pages (SPEC.md § 21.1): sorted already, cut into pages of the
// export's size, the cursor of page n + 1 being "<n+1>" and `next` null on the last. A platform with
// nothing has an empty first page.
func writePages[T any](w *writer, kind Kind, platform string, items []T, wrap func(page []T, next *string, total int64) any) error {
	total := int64(len(items))
	n := max(1, (len(items)+w.size-1)/w.size)
	for i := range n {
		part := items[min(i*w.size, len(items)):min((i+1)*w.size, len(items))]
		var next *string
		if i+1 < n {
			c := strconv.Itoa(i + 2)
			next = &c
		}
		rel, err := Layout(kind, platform, "", i+1)
		if err != nil {
			return err
		}
		name := string(kind)
		if kind == KindHomebrew {
			name = "homebrew-page"
		}
		if err := w.put(rel, name, wrap(slices.Clone(part), next, total)); err != nil {
			return err
		}
	}
	return nil
}

// build writes every document and gathers the files: the platforms it wrote, sorted.
func (w *writer) build(chosen []string) ([]string, error) {
	found := map[string]bool{}
	for _, a := range w.src.Apps {
		found[a.Platform] = true
	}
	for _, t := range w.src.Titles {
		found[t.Platform] = true
	}
	for _, e := range w.src.Homebrew {
		found[e.Platform] = true
	}
	for _, c := range w.src.Cheats {
		found[c.Platform] = true
	}
	platforms := sortedKeys(found)
	if chosen != nil {
		platforms = slices.Clone(chosen)
		slices.Sort(platforms)
		platforms = slices.Compact(platforms)
	}
	for _, p := range platforms {
		if !lantern.IsPlatform(p) {
			return nil, fmt.Errorf("static: %q is not a platform's name", clip(p, 80))
		}
		for _, step := range []func(string) error{w.apps, w.titles, w.homebrew} {
			if err := step(p); err != nil {
				return nil, err
			}
		}
	}
	if err := w.cheatSets(platforms); err != nil {
		return nil, err
	}
	return platforms, nil
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// byName orders a listing by name compared as SPEC.md § 2.3 compares names (the canonical caseless match,
// fold.Caseless: the order a server lists by, which the specification's conformance suite checks the pages
// against), then by id as bytes (§ 6.2, § 8.5).
func byName(nameA *string, idA string, nameB *string, idB string) int {
	a, b := "", ""
	if nameA != nil {
		a = *nameA
	}
	if nameB != nil {
		b = *nameB
	}
	if c := strings.Compare(fold.Caseless(a), fold.Caseless(b)); c != 0 {
		return c
	}
	return strings.Compare(idA, idB)
}

func (w *writer) apps(p string) error {
	var mine []lantern.App
	for _, a := range w.src.Apps {
		if a.Platform == p {
			mine = append(mine, a)
		}
	}
	slices.SortStableFunc(mine, func(a, b lantern.App) int { return byName(a.Name, a.ID, b.Name, b.ID) })
	items := make([]lantern.App, 0, len(mine))
	for _, a := range mine {
		doc, err := copyOf(a)
		if err != nil {
			return err
		}
		if doc.File, err = w.blob(a.File, a.SHA256, a.Size); err != nil {
			return err
		}
		if doc.Chunks, err = w.chunked(a.SHA256, a.Size); err != nil {
			return err
		}
		items = append(items, doc)
	}
	return writePages(w, KindApps, p, items, func(page []lantern.App, next *string, total int64) any {
		return lantern.AppsPage{Schema: lantern.Schema, Items: nonNil(page), Total: &total, Next: next}
	})
}

func (w *writer) titles(p string) error {
	var mine []lantern.Title
	known := map[string]bool{}
	for _, t := range w.src.Titles {
		if t.Platform == p {
			mine = append(mine, t)
			known[t.TitleID] = true
		}
	}
	// A title every app points at has its file (the suite checks it): one the source does not give is
	// made from its apps, named for the base app that has a name, else any app, else its id.
	for _, a := range w.src.Apps {
		if a.Platform != p || known[a.TitleID] {
			continue
		}
		name := a.TitleID
		for _, b := range w.src.Apps {
			if b.Platform == p && b.TitleID == a.TitleID && b.Name != nil && *b.Name != "" && (b.Type == "base" || name == a.TitleID) {
				name = *b.Name
			}
		}
		known[a.TitleID] = true
		mine = append(mine, lantern.Title{Platform: p, TitleID: a.TitleID, Name: name})
		w.made++
	}
	slices.SortStableFunc(mine, func(a, b lantern.Title) int { return byName(&a.Name, a.TitleID, &b.Name, b.TitleID) })
	items := make([]lantern.Title, 0, len(mine))
	for _, t := range mine {
		doc, err := copyOf(t)
		if err != nil {
			return err
		}
		doc.Icon, doc.Banner, doc.Screenshots = image(doc.Icon), image(doc.Banner), images(doc.Screenshots)
		doc.Schema = nil
		items = append(items, doc)
		one := doc
		one.Schema = ptr(int64(lantern.Schema))
		rel, err := Layout(KindTitle, p, t.TitleID, 0)
		if err != nil {
			return err
		}
		if err := w.put(rel, "title", one); err != nil {
			return err
		}
	}
	return writePages(w, KindTitles, p, items, func(page []lantern.Title, next *string, _ int64) any {
		return lantern.Titles{Schema: lantern.Schema, Titles: nonNil(page), Unknown: []string{}, Next: next}
	})
}

func (w *writer) homebrew(p string) error {
	var mine []lantern.Homebrew
	for _, e := range w.src.Homebrew {
		if e.Platform == p {
			mine = append(mine, e)
		}
	}
	slices.SortStableFunc(mine, func(a, b lantern.Homebrew) int { return byName(&a.Name, a.ID, &b.Name, b.ID) })
	items := make([]lantern.Homebrew, 0, len(mine))
	for _, e := range mine {
		full, err := copyOf(e)
		if err != nil {
			return err
		}
		full.Icon, full.Screenshots = image(full.Icon), images(full.Screenshots)
		full.Schema = nil
		packages := []*lantern.Package{&full.Package}
		for i := range full.Packages {
			packages = append(packages, &full.Packages[i])
		}
		for _, pkg := range packages {
			if pkg.File, err = w.blob(pkg.File, pkg.SHA256, pkg.Size); err != nil {
				return err
			}
			if pkg.Chunks, err = w.chunked(pkg.SHA256, pkg.Size); err != nil {
				return err
			}
		}
		if problems := homebrewProblems(&e); len(problems) > 0 {
			return fmt.Errorf("static: homebrew %s: %s", clip(e.ID, 80), strings.Join(problems[:min(3, len(problems))], "; "))
		}
		one := full
		one.Schema = ptr(int64(lantern.Schema))
		rel, err := Layout(KindEntry, p, e.ID, 0)
		if err != nil {
			return err
		}
		if err := w.put(rel, "homebrew", one); err != nil {
			return err
		}
		short, err := copyOf(full) // a listing's entries have no manifests: read an entry for them
		if err != nil {
			return err
		}
		short.Package.Manifest = nil
		for i := range short.Packages {
			short.Packages[i].Manifest = nil
		}
		items = append(items, short)
	}
	return writePages(w, KindHomebrew, p, items, func(page []lantern.Homebrew, next *string, total int64) any {
		return lantern.HomebrewPage{Schema: lantern.Schema, Items: nonNil(page), Total: &total, Next: next}
	})
}

func (w *writer) cheatSets(platforms []string) error {
	type key struct{ platform, title string }
	var mine []lantern.CheatSet
	for _, c := range w.src.Cheats {
		if slices.Contains(platforms, c.Platform) {
			mine = append(mine, c)
		}
	}
	str := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	slices.SortStableFunc(mine, func(a, b lantern.CheatSet) int {
		return cmp.Or(
			strings.Compare(a.Platform, b.Platform), strings.Compare(a.TitleID, b.TitleID),
			strings.Compare(str(a.BuildID), str(b.BuildID)),
			strings.Compare(fold.Case(str(a.Source)), fold.Case(str(b.Source))),
			strings.Compare(a.ID, b.ID))
	})
	groups := map[key][]lantern.CheatSet{}
	var order []key
	for _, c := range mine {
		var f File
		ok := false
		if w.src.CheatFile != nil {
			f, ok = w.src.CheatFile(c.ID)
		}
		if !ok || f.Open == nil {
			return fmt.Errorf("static: cheat set %s: no text in the library", clip(c.ID, 80))
		}
		if f.SHA256 != c.SHA256 || f.Size != c.Size {
			return fmt.Errorf("static: cheat set %s: its text is not of the size and SHA-256 the set gives", clip(c.ID, 80))
		}
		doc, err := copyOf(c)
		if err != nil {
			return err
		}
		doc.Schema = nil
		k := key{c.Platform, c.TitleID}
		if _, seen := groups[k]; !seen {
			order = append(order, k)
		}
		groups[k] = append(groups[k], doc)
		w.texts[c.ID] = f
	}
	for _, k := range order {
		rel, err := Layout(KindCheats, k.platform, k.title, 0)
		if err != nil {
			return err
		}
		if err := w.put(rel, "cheats", lantern.CheatSets{Schema: lantern.Schema, Cheats: groups[k]}); err != nil {
			return err
		}
	}
	w.cheats = len(order) > 0
	return nil
}

func ptr[T any](v T) *T { return &v }

// handshake is lantern.json (SPEC.md § 21.2): anonymous, with the scopes the files allow, 0 in `features`
// for every family a static library cannot offer, and the keys an earlier file had that this SDK does not
// know.
func (w *writer) handshake(opts ExportOptions, platforms []string, language, when string, previous *lantern.Handshake) *lantern.Handshake {
	features := map[string]int64{}
	for _, f := range lantern.Families {
		features[f] = 0
	}
	features["library"], features["titles"], features["homebrew"] = lantern.Schema, lantern.Schema, lantern.Schema
	if w.cheats {
		features["cheats"] = lantern.Schema
	}
	if len(w.indexes) > 0 {
		features["deltas"] = lantern.Schema
	}
	scopes := []string{"library"}
	if w.cheats {
		scopes = append(scopes, "cheats")
	}
	software := opts.Software
	if software == nil {
		software = &lantern.Software{Name: ptr("lantern-sdk-go"), Version: ptr(lantern.Version)}
	}
	size := int64(w.size)
	hello := &lantern.Handshake{
		Schema: lantern.Schema, UID: opts.UID, Name: opts.Name, Software: software, Base: ".",
		Versions: []int64{1}, Platforms: nonNil(platforms), Language: &language,
		Account:  lantern.Account{State: "anonymous", Scopes: scopes},
		Features: features, Limits: &lantern.Limits{PageSize: &size},
		Static: &lantern.HandshakeStatic{Generated: when, PageSize: size},
	}
	if previous != nil && len(previous.Extra) > 0 { // a rewritten file keeps the keys it does not know
		hello.Extra = previous.Extra
	}
	return hello
}

// homebrewProblems is every reason an entry is not written: its manifests (paths, digest, the profile's
// roots), its signatures, its port's data and its requirements' shapes, as a server checks them.
func homebrewProblems(e *lantern.Homebrew) []string {
	var out []string
	for _, p := range append([]lantern.Package{e.Package}, e.Packages...) {
		manifest := lantern.ManifestOf(p)
		out = append(out, lantern.ManifestProblems(manifest)...)
		if lantern.ManifestSHA256(manifest) != p.ManifestSHA256 {
			out = append(out, "manifest_sha256 is not the digest of the manifest")
		}
		if len(out) == 0 && lantern.ProfileOf(e.Platform) != nil {
			if _, err := lantern.PlanInstall(e, p); err != nil {
				out = append(out, err.Error())
			}
		}
		if e.Signature != nil {
			if valid, _ := lantern.VerifySignature(e, p); !valid {
				out = append(out, "a signature that does not verify")
			}
		}
	}
	out = append(out, lantern.PortProblems(e)...)
	return append(out, lantern.RequiresProblems(e)...)
}
