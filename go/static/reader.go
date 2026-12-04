// SPDX-License-Identifier: MIT

package static

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	lantern "github.com/JigSawFr/lantern-sdk/go"
)

// maxPages bounds a listing's pages, so that a library whose `next` never ends does not read forever.
const maxPages = 100_000

// Options tune Open. The zero value is fine.
type Options struct {
	// HTTPClient reads an address; http.DefaultClient's transport when nil. Its redirects are followed
	// over HTTPS only (SPEC.md § 21.3), and no credential is ever sent: a static library has no token.
	HTTPClient *http.Client
	// UserAgent is sent with each request; "LanternGo/<version>" when empty.
	UserAgent string
}

// Library is a static library at a root: an https:// address (http:// on loopback), a file:// URL, or a
// folder. It is safe for concurrent use.
type Library struct {
	dir  *os.Root
	base *url.URL // with a trailing slash
	http *http.Client
	ua   string

	mu    sync.Mutex
	hello *lantern.Handshake
}

// Open is the static library at root. Nothing is read yet: the first call reads lantern.json. An
// address of plain HTTP that is not a loopback one is refused (SPEC.md § 2): errors.Is(err,
// lantern.ErrInsecureTransport). Close it when it is a folder.
func Open(root string, opts Options) (*Library, error) {
	l := &Library{ua: opts.UserAgent}
	if l.ua == "" {
		l.ua = "LanternGo/" + lantern.Version
	}
	switch {
	case strings.HasPrefix(root, "file://"):
		u, err := url.Parse(root)
		if err != nil {
			return nil, fmt.Errorf("static: %q: %w", clip(root, 200), err)
		}
		p := u.Path
		// file:///D:/x is D:\x on Windows, not /D:/x
		if runtime.GOOS == "windows" && len(p) > 2 && p[0] == '/' && p[2] == ':' {
			p = p[1:]
		}
		return l.folder(filepath.FromSlash(p))
	case strings.Contains(root, "://"):
		ok, err := lantern.PlainHTTPAllowed(root)
		if err != nil {
			return nil, fmt.Errorf("static: %q: %w", clip(root, 200), err)
		}
		if !ok {
			return nil, fmt.Errorf("%w: %s: plain HTTP is allowed only to a loopback address (SPEC.md § 2)", lantern.ErrInsecureTransport, clip(root, 200))
		}
		u, err := url.Parse(root)
		if err != nil {
			return nil, fmt.Errorf("static: %q: %w", clip(root, 200), err)
		}
		u.RawQuery, u.Fragment, u.User = "", "", nil
		if !strings.HasSuffix(u.Path, "/") {
			u.Path += "/"
		}
		u.RawPath = ""
		l.base = u
		client := http.DefaultClient
		if opts.HTTPClient != nil {
			client = opts.HTTPClient
		}
		copied := *client
		copied.Jar = nil
		copied.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("static: too many redirects")
			}
			if ok, err := lantern.PlainHTTPAllowed(req.URL.String()); err != nil || !ok {
				return fmt.Errorf("%w: a redirect to %s", lantern.ErrInsecureTransport, clip(req.URL.Redacted(), 200))
			}
			return nil
		}
		l.http = &copied
		return l, nil
	}
	return l.folder(root)
}

func (l *Library) folder(path string) (*Library, error) {
	r, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	l.dir = r
	return l, nil
}

// Close releases a folder; it does nothing for an address.
func (l *Library) Close() error {
	if l.dir != nil {
		return l.dir.Close()
	}
	return nil
}

// Where is the address or the path of a file of the library; an error when rel is not a path relative to
// the root (SPEC.md § 21.1, L-21.1-2).
func (l *Library) Where(rel string) (string, error) {
	if !RelativeOK(rel) {
		return "", &lantern.DocumentError{Where: clip(rel, 100), Reason: "not a path relative to the library's root (SPEC.md § 21.1)"}
	}
	if l.dir != nil {
		return filepath.Join(l.dir.Name(), filepath.FromSlash(rel)), nil
	}
	u := *l.base
	u.Path = l.base.Path + rel
	return u.String(), nil
}

// open is a file's bytes as they come; found is false when it is not there.
func (l *Library) open(ctx context.Context, rel string) (body io.ReadCloser, found bool, err error) {
	where, err := l.Where(rel)
	if err != nil {
		return nil, false, err
	}
	if l.dir != nil {
		f, err := l.dir.Open(filepath.FromSlash(rel))
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, false, nil
			}
			return nil, false, err
		}
		if info, err := f.Stat(); err != nil || info.IsDir() {
			f.Close()
			return nil, false, nil
		}
		return f, true, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, where, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", l.ua)
	req.Header.Set("Accept", "*/*")
	resp, err := l.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		if errors.Is(err, lantern.ErrInsecureTransport) {
			return nil, false, err
		}
		return nil, false, fmt.Errorf("%w: %w", lantern.ErrTransport, err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return resp.Body, true, nil
	case http.StatusNotFound:
		resp.Body.Close()
		return nil, false, nil
	}
	resp.Body.Close()
	return nil, false, fmt.Errorf("%w: %s: status %d", lantern.ErrUnexpectedResponse, clip(where, 200), resp.StatusCode)
}

// readBytes is a file's bytes, at most limit; found is false when it is not there.
func (l *Library) readBytes(ctx context.Context, rel string, limit int64) (data []byte, found bool, err error) {
	body, found, err := l.open(ctx, rel)
	if err != nil || !found {
		return nil, false, err
	}
	defer body.Close()
	data, err = io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, true, fmt.Errorf("%w: %s: %w", lantern.ErrTransport, clip(rel, 200), err)
	}
	if int64(len(data)) > limit {
		return nil, true, &lantern.DocumentError{Where: clip(rel, 200), Reason: fmt.Sprintf("above %d bytes", limit)}
	}
	return data, true, nil
}

// document reads rel as JSON whatever its Content-Type (L-21.3-1): found is false when it is not there;
// errors.Is(err, lantern.ErrNewerSchema) for a newer schema (absent, SPEC.md § 3.2).
func document[T any, P interface {
	*T
	json.Unmarshaler
}](ctx context.Context, l *Library, rel string) (*T, bool, error) {
	raw, found, err := readBytesAs(ctx, l, rel)
	if err != nil || !found {
		return nil, found, err
	}
	doc, err := lantern.Parse[T, P](raw)
	if err != nil {
		return nil, true, fmt.Errorf("%s: %w", clip(rel, 200), err)
	}
	return doc, true, nil
}

func readBytesAs(ctx context.Context, l *Library, rel string) ([]byte, bool, error) {
	return l.readBytes(ctx, rel, lantern.MaxJSONDocument)
}

func required[T any, P interface {
	*T
	json.Unmarshaler
}](ctx context.Context, l *Library, rel string) (*T, error) {
	doc, found, err := document[T, P](ctx, l, rel)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("%w: %s", lantern.ErrNotFound, clip(rel, 200))
	}
	return doc, nil
}

// Handshake is lantern.json: a handshake with `static` (SPEC.md § 21.2). A document without it is
// errors.Is(err, lantern.ErrUnexpectedResponse); a library that does not serve version 1 is an error too.
// It reads the file again each time: compare Static.Generated to know whether the pages changed.
func (l *Library) Handshake(ctx context.Context) (*lantern.Handshake, error) {
	hello, err := required[lantern.Handshake](ctx, l, HandshakeFile)
	if err != nil {
		return nil, err
	}
	if hello.Static == nil {
		return nil, fmt.Errorf("%w: lantern.json has no static: not a static library's handshake", lantern.ErrUnexpectedResponse)
	}
	if !slices.Contains(hello.Versions, 1) {
		return nil, errors.New("static: the library does not serve version 1 of the protocol")
	}
	l.mu.Lock()
	l.hello = hello
	l.mu.Unlock()
	return hello, nil
}

func (l *Library) handshake(ctx context.Context) (*lantern.Handshake, error) {
	l.mu.Lock()
	h := l.hello
	l.mu.Unlock()
	if h != nil {
		return h, nil
	}
	return l.Handshake(ctx)
}

// pages walks a listing's pages from 1 (SPEC.md § 21.1): each file a page of T, whose `next` is the
// cursor "<n+1>" or null on the last.
func pages[T any, P interface {
	*T
	json.Unmarshaler
}, X any](ctx context.Context, l *Library, kind Kind, platform string, split func(*T) ([]X, *string)) iter.Seq2[*X, error] {
	return func(yield func(*X, error) bool) {
		if !lantern.IsPlatform(platform) {
			yield(nil, fmt.Errorf("static: %q is not a platform's name", clip(platform, 80)))
			return
		}
		hello, err := l.handshake(ctx)
		if err != nil {
			yield(nil, err)
			return
		}
		if !slices.Contains(hello.Platforms, platform) {
			return
		}
		for n := 1; n <= maxPages; n++ {
			rel, err := Layout(kind, platform, "", n)
			if err != nil {
				yield(nil, err)
				return
			}
			page, err := required[T, P](ctx, l, rel)
			if err != nil {
				yield(nil, err)
				return
			}
			items, next := split(page)
			for i := range items {
				if !yield(&items[i], nil) {
					return
				}
			}
			if next == nil {
				return
			}
			if *next != strconv.Itoa(n+1) {
				yield(nil, fmt.Errorf("%w: %s %s, page %d: next %q, not %q", lantern.ErrUnexpectedResponse, kind, platform, n, clip(*next, 40), strconv.Itoa(n+1)))
				return
			}
		}
		yield(nil, fmt.Errorf("%w: %s %s: pages without end", lantern.ErrUnexpectedResponse, kind, platform))
	}
}

// Apps are the apps of a platform, page after page (SPEC.md § 21.1). A platform the library does not list
// has none.
func (l *Library) Apps(ctx context.Context, platform string) iter.Seq2[*lantern.App, error] {
	return pages[lantern.AppsPage](ctx, l, KindApps, platform, func(p *lantern.AppsPage) ([]lantern.App, *string) {
		return p.Items, p.Next
	})
}

// Titles are every title of a platform, page after page.
func (l *Library) Titles(ctx context.Context, platform string) iter.Seq2[*lantern.Title, error] {
	return pages[lantern.Titles](ctx, l, KindTitles, platform, func(p *lantern.Titles) ([]lantern.Title, *string) {
		return p.Titles, p.Next
	})
}

// Title is a title; errors.Is(err, lantern.ErrNotFound) when the library has none.
func (l *Library) Title(ctx context.Context, platform, titleID string) (*lantern.Title, error) {
	rel, err := Layout(KindTitle, platform, titleID, 0)
	if err != nil {
		return nil, err
	}
	return required[lantern.Title](ctx, l, rel)
}

// Homebrew are the entries of a platform, without their manifests: read an entry for them
// (HomebrewEntry).
func (l *Library) Homebrew(ctx context.Context, platform string) iter.Seq2[*lantern.Homebrew, error] {
	return pages[lantern.HomebrewPage](ctx, l, KindHomebrew, platform, func(p *lantern.HomebrewPage) ([]lantern.Homebrew, *string) {
		return p.Items, p.Next
	})
}

// HomebrewEntry is a homebrew entry with its manifests; errors.Is(err, lantern.ErrNotFound) when the
// library has none.
func (l *Library) HomebrewEntry(ctx context.Context, platform, id string) (*lantern.Homebrew, error) {
	if !lantern.IsHomebrewID(id) {
		return nil, fmt.Errorf("static: %q is not a homebrew id", clip(id, 80))
	}
	rel, err := Layout(KindEntry, platform, id, 0)
	if err != nil {
		return nil, err
	}
	return required[lantern.Homebrew](ctx, l, rel)
}

// Cheats are a title's cheat sets; none when the library has no file of them (SPEC.md § 21.1).
func (l *Library) Cheats(ctx context.Context, platform, titleID string) ([]lantern.CheatSet, error) {
	rel, err := Layout(KindCheats, platform, titleID, 0)
	if err != nil {
		return nil, err
	}
	sets, found, err := document[lantern.CheatSets](ctx, l, rel)
	if err != nil || !found {
		return nil, err
	}
	return sets.Cheats, nil
}

// CheatText is a cheat set's text, checked by its size and SHA-256.
func (l *Library) CheatText(ctx context.Context, cheat *lantern.CheatSet) (string, error) {
	if cheat.Size > lantern.MaxCheatSet {
		return "", fmt.Errorf("%w: cheat set %s: %d bytes, above %d", lantern.ErrIntegrity, clip(cheat.ID, 80), cheat.Size, lantern.MaxCheatSet)
	}
	rel, err := Layout(KindCheat, "", cheat.ID, 0)
	if err != nil {
		return "", err
	}
	data, err := l.readVerified(ctx, rel, cheat.Size, cheat.SHA256)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(data) {
		return "", &lantern.DocumentError{Where: "cheat set " + clip(cheat.ID, 80), Reason: "not UTF-8"}
	}
	return string(data), nil
}

// Missing is what a device is missing (SPEC.md § 6.3), computed from the platform's whole listing by the
// rules a server follows (L-21.3-2); want, formats and satisfies as in § 6.3 (nil formats and satisfies
// are no filter).
func (l *Library) Missing(ctx context.Context, platform string, installed []lantern.InstalledApp, want, formats, satisfies []string) ([]lantern.App, error) {
	if len(want) == 0 {
		return nil, errors.New("static: want lists base, update or dlc")
	}
	for _, w := range want {
		if w != "base" && w != "update" && w != "dlc" {
			return nil, errors.New("static: want lists base, update or dlc")
		}
	}
	var apps []lantern.App
	for app, err := range l.Apps(ctx, platform) {
		if err != nil {
			return nil, err
		}
		apps = append(apps, *app)
	}
	return lantern.Missing(apps, platform, installed, want, formats, satisfies), nil
}

// HomebrewUpdates are the entries of a platform newer than what is installed, by comparing `build`
// (SPEC.md § 8.5, § 21.3): a build above the highest installed of the same id.
func (l *Library) HomebrewUpdates(ctx context.Context, platform string, installed []lantern.InstalledHomebrew) ([]lantern.Homebrew, error) {
	builds := map[string]int64{}
	for _, h := range installed {
		if cur, ok := builds[h.ID]; !ok || h.Build > cur {
			builds[h.ID] = h.Build
		}
	}
	var out []lantern.Homebrew
	for e, err := range l.Homebrew(ctx, platform) {
		if err != nil {
			return nil, err
		}
		if have, ok := builds[e.ID]; ok && e.Platform == platform && e.Build > have {
			out = append(out, *e)
		}
	}
	return out, nil
}

// ChunkIndex is the index of a file named by ref (SPEC.md § 22.1), read at ref.URL and checked before it is
// used (L-22.3-1); errors.Is(err, lantern.ErrUnusableIndex) when it is not there or fails a check, after
// which a client reads the whole file. sha256 and size are the file's, an app's or a package's.
func (l *Library) ChunkIndex(ctx context.Context, ref *lantern.ChunksRef, sha256 string, size int64) (*lantern.ChunkList, error) {
	if ref == nil || ref.Size <= 0 || ref.Size > lantern.ChunkIndexLimit {
		return nil, fmt.Errorf("%w: no chunk index of a size a client reads", lantern.ErrUnusableIndex)
	}
	raw, found, err := l.readBytes(ctx, ref.URL, ref.Size)
	if err != nil {
		if errors.Is(err, lantern.ErrTransport) || ctx.Err() != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", lantern.ErrUnusableIndex, err)
	}
	if !found {
		return nil, fmt.Errorf("%w: %s: not in the library", lantern.ErrUnusableIndex, clip(ref.URL, 200))
	}
	return lantern.ReadChunkIndex(raw, ref, sha256, size)
}

// readVerified is a file's bytes, checked by its size and SHA-256 as from a server (SPEC.md § 6.6).
func (l *Library) readVerified(ctx context.Context, rel string, size int64, sha string) ([]byte, error) {
	f, err := l.OpenFile(ctx, rel, size, sha)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	return data, nil
}

// OpenFile opens a file of the library by the path its document gives (an app's or a package's `file`)
// and the size and SHA-256 that document gives. The bytes are checked as they come: the last Read gives
// the end only when they are those of the document, and an error that errors.Is(err,
// lantern.ErrIntegrity) otherwise. A web host may compress what it serves: the bytes are checked once
// decoded. errors.Is(err, lantern.ErrNotFound) when the library has no such file.
func (l *Library) OpenFile(ctx context.Context, rel string, size int64, sha256 string) (io.ReadCloser, error) {
	if size < 0 || !lantern.SHA256Pattern.MatchString(sha256) {
		return nil, &lantern.DocumentError{Where: clip(rel, 200), Reason: "no size or SHA-256"}
	}
	body, found, err := l.open(ctx, rel)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("%w: %s", lantern.ErrNotFound, clip(rel, 200))
	}
	return &verified{body: body, hash: lantern.NewSha256(), size: size, sha: sha256, name: clip(rel, 200)}, nil
}

// verified reads a file and checks its length and SHA-256 at its end.
type verified struct {
	body   io.ReadCloser
	hash   *lantern.Sha256
	size   int64
	sha    string
	name   string
	failed error
}

func (v *verified) Read(p []byte) (int, error) {
	if v.failed != nil {
		return 0, v.failed
	}
	got := v.hash.Size()
	if got >= v.size {
		var one [1]byte
		n, err := v.body.Read(one[:])
		if n > 0 {
			v.failed = fmt.Errorf("%w: %s: more than the %d bytes of the document", lantern.ErrIntegrity, v.name, v.size)
			return 0, v.failed
		}
		if err != nil && err != io.EOF {
			v.failed = fmt.Errorf("%w: %w", lantern.ErrTransport, err)
			return 0, v.failed
		}
		if v.hash.Hex() != v.sha {
			v.failed = fmt.Errorf("%w: %s: SHA-256 %s, the document says %s", lantern.ErrIntegrity, v.name, v.hash.Hex(), v.sha)
			return 0, v.failed
		}
		v.failed = io.EOF
		return 0, io.EOF
	}
	if room := v.size - got; int64(len(p)) > room {
		p = p[:room]
	}
	n, err := v.body.Read(p)
	_, _ = v.hash.Write(p[:n])
	switch {
	case err == nil:
		return n, nil
	case err == io.EOF:
		if v.hash.Size() < v.size {
			v.failed = fmt.Errorf("%w: %s: %d bytes of %d", lantern.ErrIntegrity, v.name, v.hash.Size(), v.size)
			return n, v.failed
		}
		return n, nil
	default:
		v.failed = fmt.Errorf("%w: %w", lantern.ErrTransport, err)
		return n, v.failed
	}
}

func (v *verified) Close() error { return v.body.Close() }

// DownloadApp saves an app's file at dest, through dest+".part", renamed only once its size and SHA-256
// are the document's (SPEC.md § 6.6); an error that errors.Is(err, lantern.ErrIntegrity) otherwise, and
// nothing is kept. progress, when not nil, is told the bytes done and the file's size.
func (l *Library) DownloadApp(ctx context.Context, app *lantern.App, dest string, progress func(done, total int64)) error {
	return l.Download(ctx, app.File, app.Size, app.SHA256, dest, progress)
}

// DownloadPackage is DownloadApp for a homebrew package's file.
func (l *Library) DownloadPackage(ctx context.Context, pkg *lantern.Package, dest string, progress func(done, total int64)) error {
	return l.Download(ctx, pkg.File, pkg.Size, pkg.SHA256, dest, progress)
}

// Download saves the file at path rel, which a document gives with its size and SHA-256, at dest; see
// DownloadApp.
func (l *Library) Download(ctx context.Context, rel string, size int64, sha256, dest string, progress func(done, total int64)) (err error) {
	f, err := l.OpenFile(ctx, rel, size, sha256)
	if err != nil {
		return err
	}
	defer f.Close()
	part := dest + ".part"
	out, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			out.Close()
			os.Remove(part)
		}
	}()
	var done int64
	buf := make([]byte, 64<<10)
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			if _, werr := out.Write(buf[:n]); werr != nil {
				return werr
			}
			done += int64(n)
			if progress != nil {
				progress(done, size)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
	}
	if err = out.Close(); err != nil {
		return err
	}
	return os.Rename(part, dest)
}
