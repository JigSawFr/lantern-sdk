// SPDX-License-Identifier: MIT

package server_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/internal/coding"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
	"github.com/boreale-labs/lantern-sdk/go/schema"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

const uid = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f"

type fixture struct {
	t   *testing.T
	s   *server.Server
	lib *server.MemoryLibrary
	ts  *httptest.Server
	clk *clock // the clock the server reads, when the test moves it
}

func newFixture(t *testing.T, opts server.Options) *fixture {
	t.Helper()
	lib, err := demo.Library()
	if err != nil {
		t.Fatal(err)
	}
	return newFixtureOver(t, lib, opts)
}

func newFixtureOver(t *testing.T, lib server.Library, opts server.Options) *fixture {
	t.Helper()
	if opts.UID == "" {
		opts.UID = uid
	}
	if opts.Name == "" {
		opts.Name = "Test shelf"
	}
	s, err := server.New(lib, opts)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	for _, p := range s.Patterns() {
		mux.Handle(p, s)
	}
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	f := &fixture{t: t, s: s, ts: ts}
	f.lib, _ = lib.(*server.MemoryLibrary)
	return f
}

type response struct {
	*http.Response
	body []byte
}

func (f *fixture) do(method, path string, body []byte, headers ...string) response {
	f.t.Helper()
	req, err := http.NewRequest(method, f.ts.URL+path, bytes.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	// the transport must not add Accept-Encoding: gzip, or decode it, on its own
	tr := &http.Transport{DisableCompression: true}
	defer tr.CloseIdleConnections()
	res, err := (&http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return response{res, raw}
}

func (f *fixture) get(path string, headers ...string) response {
	f.t.Helper()
	return f.do("GET", "/api/lantern/v1"+path, nil, headers...)
}

func (r response) json(t *testing.T, into any) {
	t.Helper()
	if err := json.Unmarshal(r.body, into); err != nil {
		t.Fatalf("%s: %v\n%s", r.Request.URL, err, r.body)
	}
}

func (r response) problem(t *testing.T, status int, code string) {
	t.Helper()
	if r.StatusCode != status {
		t.Fatalf("%s %s: %d, expected %d\n%s", r.Request.Method, r.Request.URL.Path, r.StatusCode, status, r.body)
	}
	if r.Request.Method == "HEAD" {
		if len(r.body) != 0 {
			t.Fatalf("a HEAD with a body: %s", r.body)
		}
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "application/problem+json" {
		t.Fatalf("an error is %q", ct)
	}
	var p lantern.Problem
	r.json(t, &p)
	if p.Code != code || int(p.Status) != status || p.Schema != 1 {
		t.Fatalf("problem %+v, expected %d %s", p, status, code)
	}
	value, err := lantern.LoadJSON(r.body, lantern.LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if problems, _ := schema.Validate("problem", value); len(problems) > 0 {
		t.Fatalf("problem document: %v", problems)
	}
}

func (r response) valid(t *testing.T, name string) {
	t.Helper()
	value, err := lantern.LoadJSON(r.body, lantern.LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if problems, err := schema.Validate(name, value); err != nil || len(problems) > 0 {
		t.Fatalf("%s: %v %v\n%s", name, err, problems, r.body)
	}
}

func (f *fixture) apps(query string, headers ...string) (lantern.AppsPage, response) {
	f.t.Helper()
	r := f.get("/apps"+query, headers...)
	if r.StatusCode != 200 {
		f.t.Fatalf("apps%s: %d %s", query, r.StatusCode, r.body)
	}
	var page lantern.AppsPage
	r.json(f.t, &page)
	r.valid(f.t, "apps")
	return page, r
}

func names(apps []lantern.App) []string {
	var out []string
	for _, a := range apps {
		out = append(out, *a.Name+"/"+a.AppID+"/"+fmt.Sprint(a.VersionCode))
	}
	return out
}

func TestHandshake(t *testing.T) {
	f := newFixture(t, server.Options{SoftwareName: "Example", SoftwareVersion: "1.2.3", Motd: "Hello"})
	a := f.do("GET", "/.well-known/lantern", nil)
	b := f.do("GET", "/api/lantern/v1/", nil)
	c := f.do("GET", "/api/lantern/v1", nil)
	if a.StatusCode != 200 || !bytes.Equal(a.body, b.body) || !bytes.Equal(a.body, c.body) {
		t.Fatalf("the three addresses of the handshake differ:\n%s\n%s", a.body, b.body)
	}
	a.valid(t, "handshake")
	var h lantern.Handshake
	a.json(t, &h)
	if h.UID != uid || h.Account.State != "anonymous" || !slices.Equal(h.Platforms, []string{"3ds", "android", "linux", "switch"}) ||
		h.Features["library"] != 1 || h.Features["titles"] != 1 || h.Features["cheats"] != 0 || h.Features["pairing"] != 0 || h.Features["signatures"] != 0 ||
		*h.Limits.PageSize != 500 || h.Base != "/api/lantern" || *h.Software.Name != "Example" || *h.Language != "en" {
		t.Fatalf("handshake: %s", a.body)
	}
	if h.Auth != nil || h.Peers != nil {
		t.Fatal("no signatures, no peers: no auth, no peers")
	}
	if a.Header.Get("Content-Language") != "en" {
		t.Fatal("Content-Language with a motd")
	}
	if len(h.Features) != len(lantern.Families) {
		t.Fatalf("every family has its schema or 0: %v", h.Features)
	}
}

func TestHandshakeCaching(t *testing.T) {
	f := newFixture(t, server.Options{})
	r := f.do("GET", "/.well-known/lantern", nil)
	etag := r.Header.Get("ETag")
	if etag == "" || r.Header.Get("Cache-Control") != "no-cache" {
		t.Fatalf("caching headers: %v", r.Header)
	}
	again := f.do("GET", "/.well-known/lantern", nil, "If-None-Match", etag)
	if again.StatusCode != 304 || len(again.body) != 0 || again.Header.Get("ETag") != etag {
		t.Fatalf("304: %d %q", again.StatusCode, again.body)
	}
	if f.do("GET", "/.well-known/lantern", nil, "If-None-Match", `W/"x", `+etag).StatusCode != 304 || f.do("GET", "/.well-known/lantern", nil, "If-None-Match", "*").StatusCode != 304 {
		t.Fatal("weak comparison and *")
	}
	head := f.do("HEAD", "/.well-known/lantern", nil)
	if head.StatusCode != 200 || len(head.body) != 0 || head.Header.Get("ETag") != etag {
		t.Fatal("HEAD answers as GET, without a body")
	}
}

func TestCompression(t *testing.T) {
	f := newFixture(t, server.Options{})
	plain := f.get("/apps")
	for _, tc := range []struct{ ask, want string }{
		{"zstd, gzip;q=0.8", "zstd"},
		{"gzip", "gzip"},
		{"zstd", "zstd"},
		{"br", "br"},
		{"gzip, zstd, br", "br"}, // a tie goes to br, then zstd, then gzip
		{"gzip, zstd;q=0.5", "gzip"},
		{"*", "br"},
		{"*;q=0.5, gzip", "gzip"},
		{"identity", ""},
		{"gzip;q=0, br;q=0, zstd;q=0", ""},
		{"deflate", ""},
	} {
		z := f.get("/apps", "Accept-Encoding", tc.ask)
		if got := z.Header.Get("Content-Encoding"); got != tc.want {
			t.Fatalf("Accept-Encoding %q: Content-Encoding %q, want %q", tc.ask, got, tc.want)
		}
		if tc.want == "" {
			continue
		}
		if z.Header.Get("ETag") == plain.Header.Get("ETag") || !strings.Contains(z.Header.Get("ETag"), tc.want) ||
			!strings.Contains(z.Header.Get("Vary"), "Accept-Encoding") {
			t.Fatalf("%s: %v", tc.want, z.Header)
		}
		r, release, err := coding.Reader(tc.want, bytes.NewReader(z.body))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(r)
		release()
		if err != nil || !bytes.Equal(raw, plain.body) {
			t.Fatalf("%s: the compressed JSON is not the plain one (%v)", tc.want, err)
		}
		// the tag of a coding answers a conditional GET with a 304
		if f.get("/apps", "Accept-Encoding", tc.ask, "If-None-Match", z.Header.Get("ETag")).StatusCode != 304 {
			t.Fatalf("%s: If-None-Match with its ETag is not a 304", tc.want)
		}
	}
	// a file is never compressed (L-2.1-2)
	file := f.fileOf(t, "Lumen Drift", 0)
	if f.do("GET", file, nil, "Accept-Encoding", "gzip, br, zstd").Header.Get("Content-Encoding") != "" {
		t.Fatal("a file with a Content-Encoding")
	}
}

func (f *fixture) fileOf(t *testing.T, name string, code int64) string {
	t.Helper()
	page, _ := f.apps("?q=" + url.QueryEscape(name))
	for _, a := range page.Items {
		if *a.Name == name && a.VersionCode == code && a.Format != "xcz" && a.Format != "nsz" {
			return a.File
		}
	}
	t.Fatalf("no %s %d", name, code)
	return ""
}

func TestTokensAreRefused(t *testing.T) {
	f := newFixture(t, server.Options{})
	for _, path := range []string{"/.well-known/lantern", "/api/lantern/v1/", "/api/lantern/v1/apps"} {
		bad := f.do("GET", path, nil, "Authorization", "Bearer et_abc")
		bad.problem(t, 401, "unauthorized")
		if c := bad.Header.Get("WWW-Authenticate"); !strings.HasPrefix(c, "Bearer") || !strings.Contains(c, `error="invalid_token"`) {
			t.Fatalf("challenge %q", c)
		}
		basic := f.do("GET", path, nil, "Authorization", "Basic dXNlcjpwYXNz")
		basic.problem(t, 401, "unauthorized")
		if c := basic.Header.Get("WWW-Authenticate"); strings.Contains(strings.ToLower(c), "basic") || !strings.HasPrefix(c, "Bearer") {
			t.Fatalf("challenge %q", c)
		}
	}
}

func TestRoutes(t *testing.T) {
	f := newFixture(t, server.Options{})
	f.get("/apps/").problem(t, 404, "not_found")
	f.get("/nothing").problem(t, 404, "not_found")
	plain := newFixtureOver(t, server.NewMemoryLibrary("/api/lantern"), server.Options{})
	plain.get("/titles").problem(t, 404, "not_found") // a family the server does not offer
	plain.get("/changes").problem(t, 404, "not_found")
	plain.get("/homebrew").problem(t, 404, "not_found")
	f.get("/files/").problem(t, 404, "not_found")
	r := f.do("POST", "/api/lantern/v1/apps", []byte("{}"), "Content-Type", "application/json")
	r.problem(t, 405, "bad_request")
	if r.Header.Get("Allow") != "GET, HEAD" {
		t.Fatalf("Allow %q", r.Header.Get("Allow"))
	}
	f.do("GET", "/api/lantern/v1/apps/missing", nil).problem(t, 405, "bad_request")
	f.do("DELETE", "/.well-known/lantern", nil).problem(t, 405, "bad_request")
	f.do("HEAD", "/api/lantern/v1/apps/", nil).problem(t, 404, "not_found")
	if r := f.do("OPTIONS", "/api/lantern/v1/apps", nil); r.StatusCode != 405 {
		t.Fatalf("an OPTIONS that is no preflight: %d", r.StatusCode)
	}
	for _, path := range []string{"/api/lantern/v1/apps?page_size=1", "/.well-known/lantern", "/api/lantern/v1/nothing"} {
		if r := f.do("GET", path, nil); r.StatusCode >= 300 && r.StatusCode < 400 {
			t.Fatalf("%s redirects", path)
		}
	}
}

func TestAppsListing(t *testing.T) {
	f := newFixture(t, server.Options{})
	all, _ := f.apps("?page_size=1000")
	if *all.Total != 11 || len(all.Items) != 11 || all.Next != nil {
		t.Fatalf("total %d items %d next %v", *all.Total, len(all.Items), all.Next)
	}
	// the default order: by name compared as SPEC.md § 2.3 says (É is e), ties by id
	var order []string
	for _, a := range all.Items {
		order = append(order, *a.Name)
	}
	if !slices.Equal(slices.Compact(order), []string{"Copper Moth", "Éclat du Verger", "Lumen Android", "Lumen Drift", "Lumen Drift: Comet Pack", "Quiet Tide"}) {
		t.Fatalf("not by name: %v", order)
	}
	for _, a := range all.Items {
		if !strings.HasPrefix(a.File, "/api/lantern/v1/files/f_") {
			t.Fatalf("file %q", a.File)
		}
	}
	// filters
	if p, _ := f.apps("?type=update&platform=switch"); len(p.Items) != 3 {
		t.Fatalf("updates: %v", names(p.Items))
	}
	if p, _ := f.apps("?title_id=0100AB1200010000"); len(p.Items) != 4 {
		t.Fatalf("a title's apps: %v", names(p.Items))
	}
	if p, _ := f.apps("?format=nsz"); len(p.Items) != 3 {
		t.Fatalf("nsz: %v", names(p.Items))
	}
	if p, _ := f.apps("?format=zzz"); len(p.Items) != 0 || p.Next != nil || *p.Total != 0 {
		t.Fatal("a format no app has gives an empty list")
	}
	if p, _ := f.apps("", "Lantern-Platform", "android"); len(p.Items) != 1 {
		t.Fatalf("the header: %v", names(p.Items))
	}
	if p, _ := f.apps("?platform=switch", "Lantern-Platform", "android"); len(p.Items) != 10 {
		t.Fatalf("?platform= overrides the header: %v", names(p.Items))
	}
	if p, _ := f.apps("", "Lantern-Platform", "web"); len(p.Items) != 0 {
		t.Fatal("nothing is of web")
	}
	if p, _ := f.apps("", "Lantern-Platform", "ios"); len(p.Items) != 0 {
		t.Fatal("a platform the server does not serve gives an empty list")
	}
	if p, _ := f.apps("?platform=&type=&format=&title_id=&q=&sort=&cursor=&page_size="); len(p.Items) != 11 {
		t.Fatal("empty values are absent")
	}
	if p, _ := f.apps("?x-unknown=1"); len(p.Items) != 11 {
		t.Fatal("an unknown parameter is ignored")
	}
	// bad requests
	for _, q := range []string{"?type=Base", "?title_id=a%20b", "?sort=size", "?sort=name&sort=added", "?page_size=0", "?page_size=-1",
		"?page_size=abc", "?q=" + strings.Repeat("a", 257), "?cursor=nonsense", "?platform=Switch", "?platform=a_b", "?type=a&type=b", "?%zz"} {
		f.get("/apps"+q).problem(t, 400, "bad_request")
	}
	f.get("/apps", "Lantern-Platform", "not a platform").problem(t, 400, "bad_request")
	if p, _ := f.apps("?page_size=99999999999999999999999"); len(p.Items) != 11 {
		t.Fatal("a page size beyond the limit is lowered")
	}
	// HEAD answers as GET
	head := f.do("HEAD", "/api/lantern/v1/apps?page_size=2", nil)
	get := f.get("/apps?page_size=2")
	if head.StatusCode != 200 || len(head.body) != 0 || head.Header.Get("ETag") != get.Header.Get("ETag") || head.Header.Get("Content-Length") != get.Header.Get("Content-Length") {
		t.Fatal("HEAD is GET without a body")
	}
}

func TestAppsSearch(t *testing.T) {
	f := newFixture(t, server.Options{})
	for _, q := range []string{"éclat", "ÉCLAT", "éclat", "Eclat", "VERGER", "du v"} {
		p, _ := f.apps("?q=" + url.QueryEscape(q))
		want := q != "Eclat"
		if (len(p.Items) == 1) != want || (want && *p.Items[0].Name != "Éclat du Verger") {
			t.Errorf("q=%q: %v", q, names(p.Items))
		}
	}
	if p, _ := f.apps("?q=" + url.QueryEscape("LUMEN")); len(p.Items) != 5 {
		t.Fatalf("lumen: %v", names(p.Items)) // four of Lumen Drift's and the Android one
	}
}

func TestAppsSorts(t *testing.T) {
	f := newFixture(t, server.Options{})
	added, _ := f.apps("?sort=added")
	var times []string
	for _, a := range added.Items {
		times = append(times, *a.Added)
	}
	if !slices.IsSortedFunc(times, func(a, b string) int { return strings.Compare(b, a) }) {
		t.Fatalf("not newest first: %v", times)
	}
	release, _ := f.apps("?sort=release")
	ids := []string{}
	for _, a := range release.Items {
		ids = append(ids, a.ID)
	}
	if !slices.IsSorted(ids) {
		t.Fatalf("no release known: by id, %v", ids)
	}
}

func TestCursors(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	clock := &atomic.Int64{}
	clock.Store(now.Unix())
	f := newFixture(t, server.Options{Secret: bytes.Repeat([]byte{7}, 32), Now: func() time.Time { return time.Unix(clock.Load(), 0) }})
	var seen []string
	cursor := ""
	for pages := 0; ; pages++ {
		q := "?page_size=3"
		if cursor != "" {
			q += "&cursor=" + url.QueryEscape(cursor)
		}
		p, _ := f.apps(q)
		for _, a := range p.Items {
			seen = append(seen, a.ID)
		}
		if p.Next == nil {
			break
		}
		cursor = *p.Next
		if pages > 10 {
			t.Fatal("never ends")
		}
		if pages == 1 { // the library changes while it is read: nothing is skipped or repeated
			if _, err := f.lib.AddAppBytes(lantern.App{Platform: "switch", TitleID: "0100AB1200010000", AppID: "0100AB1200012002", Type: "dlc", Name: ptr("Zzz Added"), Format: "nsp"}, []byte("x")); err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(seen) != 12 && len(seen) != 11 {
		t.Fatalf("%d items: %v", len(seen), seen)
	}
	if len(slices.Compact(slices.Sorted(slices.Values(seen)))) != len(seen) {
		t.Fatalf("an app twice: %v", seen)
	}
	// a cursor of another listing is a 400, a forged one too, an expired one a 410
	p, _ := f.apps("?page_size=3")
	other := f.get("/apps?page_size=3&type=update&cursor=" + url.QueryEscape(*p.Next))
	other.problem(t, 400, "bad_request")
	f.get("/apps?cursor="+url.QueryEscape(*p.Next+"x")).problem(t, 400, "bad_request")
	f.get("/apps?page_size=3&cursor=" + url.QueryEscape(*p.Next)) // good now
	clock.Add(3601)
	f.get("/apps?page_size=3&cursor="+url.QueryEscape(*p.Next)).problem(t, 410, "gone")
	// the same request twice gives the same page, so the same ETag
	a, b := f.get("/apps?page_size=3"), f.get("/apps?page_size=3")
	if a.Header.Get("ETag") != b.Header.Get("ETag") {
		t.Fatal("two identical requests, two ETags")
	}
}

func ptr[T any](v T) *T { return &v }

func (f *fixture) missing(body string, headers ...string) response {
	f.t.Helper()
	return f.do("POST", "/api/lantern/v1/apps/missing", []byte(body), append([]string{"Content-Type", "application/json", "Lantern-Platform", "switch"}, headers...)...)
}

func TestMissing(t *testing.T) {
	f := newFixture(t, server.Options{})
	list := func(r response) []string {
		t.Helper()
		if r.StatusCode != 200 {
			t.Fatalf("%d %s", r.StatusCode, r.body)
		}
		r.valid(t, "apps")
		var page lantern.AppsPage
		r.json(t, &page)
		return names(page.Items)
	}
	got := list(f.missing(`{"schema":1,"installed":[{"app_id":"0100AB1200010000","version_code":0}],"want":["update","dlc"]}`))
	if !slices.Equal(got, []string{"Lumen Drift/0100AB1200010800/131072", "Lumen Drift: Comet Pack/0100AB1200011001/0"}) {
		t.Fatalf("missing: %v", got)
	}
	got = list(f.missing(`{"schema":1,"installed":[],"want":["base"],"formats":["nsp"]}`))
	if !slices.Equal(got, []string{"Éclat du Verger/0100AA7800040000/0", "Lumen Drift/0100AB1200010000/0", "Quiet Tide/0100EF5600030000/0"}) {
		t.Fatalf("a device that reads nsp: %v", got)
	}
	got = list(f.missing(`{"schema":1,"installed":[],"want":["base"],"formats":["nsp","nsz","xcz","xci"],"satisfies":[]}`))
	if len(got) != 4 {
		t.Fatalf("satisfying nothing leaves out what requires: %v", got)
	}
	got = list(f.missing(`{"schema":1,"installed":[],"want":["base"],"formats":[]}`))
	if len(got) != 0 {
		t.Fatalf("empty formats: %v", got)
	}
	// the base installed is the version of the variant that includes the update it was built from (L-6.3-4):
	// that update is not missing, whichever variant it is the device has
	got = list(f.missing(`{"schema":1,"installed":[{"app_id":"0100CD3400020000","version_code":0}],"want":["update"]}`))
	if len(got) != 0 {
		t.Fatalf("copper moth: %v", got)
	}
	got = list(f.missing(`{"schema":1,"installed":[{"app_id":"0100CD3400020000","version_code":196608}],"want":["update"]}`))
	if len(got) != 0 {
		t.Fatalf("nothing above the highest installed: %v", got)
	}
	// another platform
	r := f.do("POST", "/api/lantern/v1/apps/missing?platform=android", []byte(`{"schema":1,"installed":[],"want":["base"]}`), "Content-Type", "application/json; charset=utf-8")
	if got := list(r); len(got) != 1 {
		t.Fatalf("android: %v", got)
	}
	// a cursor over the same request
	var page lantern.AppsPage
	r = f.do("POST", "/api/lantern/v1/apps/missing?page_size=2", []byte(`{"schema":1,"installed":[],"want":["base"]}`), "Content-Type", "application/json", "Lantern-Platform", "switch")
	r.json(t, &page)
	if len(page.Items) != 2 || page.Next == nil {
		t.Fatal("a page of two")
	}
	more := f.do("POST", "/api/lantern/v1/apps/missing?page_size=2&cursor="+url.QueryEscape(*page.Next), []byte(`{"schema":1,"installed":[],"want":["base"]}`), "Content-Type", "application/json", "Lantern-Platform", "switch")
	if more.StatusCode != 200 {
		t.Fatalf("%d %s", more.StatusCode, more.body)
	}
	changed := f.do("POST", "/api/lantern/v1/apps/missing?page_size=2&cursor="+url.QueryEscape(*page.Next), []byte(`{"schema":1,"installed":[],"want":["dlc"]}`), "Content-Type", "application/json", "Lantern-Platform", "switch")
	changed.problem(t, 400, "bad_request")
}

func TestMissingBadRequests(t *testing.T) {
	f := newFixture(t, server.Options{})
	for name, body := range map[string]string{
		"no want":           `{"schema":1,"installed":[],"want":[]}`,
		"another want":      `{"schema":1,"installed":[],"want":["all"]}`,
		"no installed":      `{"schema":1,"want":["base"]}`,
		"installed object":  `{"schema":1,"installed":{},"want":["base"]}`,
		"bad app id":        `{"schema":1,"installed":[{"app_id":"a b","version_code":0}],"want":["base"]}`,
		"negative version":  `{"schema":1,"installed":[{"app_id":"a","version_code":-1}],"want":["base"]}`,
		"formats not list":  `{"schema":1,"installed":[],"want":["base"],"formats":"nsp"}`,
		"bad format word":   `{"schema":1,"installed":[],"want":["base"],"formats":["NSP"]}`,
		"17 formats":        `{"schema":1,"installed":[],"want":["base"],"formats":["a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p","q"]}`,
		"bad token":         `{"schema":1,"installed":[],"want":["base"],"satisfies":["-x"]}`,
		"no schema":         `{"installed":[],"want":["base"]}`,
		"schema as text":    `{"schema":"1","installed":[],"want":["base"]}`,
		"not JSON":          `{`,
		"a member twice":    `{"schema":1,"schema":1,"installed":[],"want":["base"]}`,
		"a big integer":     `{"schema":1,"installed":[{"app_id":"a","version_code":9007199254740993}],"want":["base"]}`,
		"a float schema":    `{"schema":1.0,"installed":[],"want":["base"]}`,
		"an array":          `[]`,
		"too deep":          `{"schema":1,"installed":[],"want":["base"],"x":` + strings.Repeat("[", 20) + strings.Repeat("]", 20) + `}`,
		"a string too long": `{"schema":1,"installed":[],"want":["base"],"x":"` + strings.Repeat("a", 5000) + `"}`,
	} {
		if r := f.missing(body); r.StatusCode != 400 {
			t.Errorf("%s: %d %s", name, r.StatusCode, r.body)
		} else {
			r.problem(t, 400, "bad_request")
		}
	}
	f.missing(`{"schema":2,"installed":[],"want":["base"]}`).problem(t, 422, "unsupported_schema")
	f.do("POST", "/api/lantern/v1/apps/missing", []byte(`{"schema":1,"installed":[],"want":["base"]}`), "Content-Type", "application/json").problem(t, 400, "bad_request") // no platform
	f.missing(`{"schema":1,"installed":[],"want":["base"]}`, "Content-Type", "text/plain").problem(t, 400, "bad_request")
	f.missing(`{"schema":1,"installed":[],"want":["base"]}`, "Content-Type", "application/json; charset=latin1").problem(t, 400, "bad_request")
	f.missing(strings.Repeat(" ", 1<<20+1)).problem(t, 413, "too_large")
	f.do("POST", "/api/lantern/v1/apps/missing", nil, "Lantern-Platform", "switch").problem(t, 400, "bad_request") // no body, no type
}

func TestMissingIgnoresWhatItDoesNotKnow(t *testing.T) {
	f := newFixture(t, server.Options{})
	r := f.missing(`{"schema":1,"installed":[{"app_id":"0100FFFF00000000","version_code":5},{"app_id":"0100AB1200010000","version_code":0},{"app_id":"0100AB1200010000","version_code":65536}],"want":["update"],"x-extra":true}`)
	var page lantern.AppsPage
	r.json(t, &page)
	if len(page.Items) != 1 || page.Items[0].VersionCode != 131072 {
		t.Fatalf("%s", r.body)
	}
}

func hexSum(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestFiles(t *testing.T) {
	f := newFixture(t, server.Options{})
	page, _ := f.apps("?q=" + url.QueryEscape("Copper Moth") + "&type=base&format=xci")
	app := page.Items[0]
	data := demo.Blob("0100CD3400020000v0", 4000)
	digest := "sha-256=:" + base64.StdEncoding.EncodeToString(mustHex(app.SHA256)) + ":"
	if app.SHA256 != hexSum(data) || app.Size != 4000 {
		t.Fatal("the demo's file is not the one its app says")
	}
	check := func(r response, status int, want []byte, rng string) {
		t.Helper()
		if r.StatusCode != status || !bytes.Equal(r.body, want) {
			t.Fatalf("%d, %d bytes (expected %d, %d bytes)\n%s", r.StatusCode, len(r.body), status, len(want), r.Header)
		}
		if r.Header.Get("Repr-Digest") != digest || r.Header.Get("Accept-Ranges") != "bytes" || r.Header.Get("ETag") == "" ||
			r.Header.Get("Content-Length") != fmt.Sprint(len(want)) || r.Header.Get("Content-Range") != rng || r.Header.Get("Content-Encoding") != "" {
			t.Fatalf("headers: %v", r.Header)
		}
	}
	whole := f.do("GET", app.File, nil)
	check(whole, 200, data, "")
	etag := whole.Header.Get("ETag")
	if !strings.HasPrefix(etag, `"`) || strings.HasPrefix(etag, "W/") {
		t.Fatalf("a strong ETag: %q", etag)
	}
	check(f.do("GET", app.File, nil, "Range", "bytes=0-99"), 206, data[:100], "bytes 0-99/4000")
	check(f.do("GET", app.File, nil, "Range", "bytes=3900-"), 206, data[3900:], "bytes 3900-3999/4000")
	check(f.do("GET", app.File, nil, "Range", "bytes=-500"), 206, data[3500:], "bytes 3500-3999/4000")
	check(f.do("GET", app.File, nil, "Range", "bytes=3990-9999"), 206, data[3990:], "bytes 3990-3999/4000")
	check(f.do("GET", app.File, nil, "Range", "bytes=-99999"), 206, data, "bytes 0-3999/4000")
	check(f.do("GET", app.File, nil, "Range", "bytes=10-20", "If-Range", etag), 206, data[10:21], "bytes 10-20/4000")
	check(f.do("GET", app.File, nil, "Range", "bytes=10-20", "If-Range", `"other"`), 200, data, "")
	check(f.do("GET", app.File, nil, "Range", "bytes=0-1, 5-6"), 200, data, "") // several ranges: the whole file, never multipart
	check(f.do("GET", app.File, nil, "Range", "items=0-1"), 200, data, "")
	check(f.do("GET", app.File, nil, "Range", "bytes=20-10"), 200, data, "")
	f.do("GET", app.File, nil, "Range", "bytes=99999999999999999999-").problem(t, 416, "bad_request")
	check(f.do("GET", app.File, nil, "Range", "bytes=0-99999999999999999999"), 206, data, "bytes 0-3999/4000")
}

func mustHex(s string) []byte {
	raw, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return raw
}

func TestFilesUnsatisfiableAndHead(t *testing.T) {
	f := newFixture(t, server.Options{})
	file := f.fileOf(t, "Copper Moth", 0)
	for _, rng := range []string{"bytes=4000-", "bytes=5000-6000", "bytes=-0"} {
		r := f.do("GET", file, nil, "Range", rng)
		r.problem(t, 416, "bad_request")
		if r.Header.Get("Content-Range") != "bytes */4000" {
			t.Fatalf("%s: Content-Range %q", rng, r.Header.Get("Content-Range"))
		}
	}
	head := f.do("HEAD", file, nil)
	if head.StatusCode != 200 || len(head.body) != 0 || head.Header.Get("Content-Length") != "4000" || head.Header.Get("Repr-Digest") == "" {
		t.Fatalf("HEAD: %d %v", head.StatusCode, head.Header)
	}
	ranged := f.do("HEAD", file, nil, "Range", "bytes=0-9")
	if ranged.StatusCode != 206 || ranged.Header.Get("Content-Length") != "10" || ranged.Header.Get("Repr-Digest") == "" || len(ranged.body) != 0 {
		t.Fatalf("HEAD of a range: %d %v", ranged.StatusCode, ranged.Header)
	}
	f.do("HEAD", file, nil, "Range", "bytes=9999-").problem(t, 416, "bad_request")
	f.do("GET", "/api/lantern/v1/files/f_unknown", nil).problem(t, 404, "not_found")
	f.do("HEAD", "/api/lantern/v1/files/f_unknown", nil).problem(t, 404, "not_found")
	f.do("POST", file, nil).problem(t, 405, "bad_request")
}

func TestEmptyFile(t *testing.T) {
	f := newFixture(t, server.Options{})
	file := f.fileOf(t, "Quiet Tide", 0)
	r := f.do("GET", file, nil)
	if r.StatusCode != 200 || len(r.body) != 0 || r.Header.Get("Content-Length") != "0" {
		t.Fatalf("an empty file: %d %v", r.StatusCode, r.Header)
	}
	if want := "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:"; r.Header.Get("Repr-Digest") != want {
		t.Fatalf("the digest of nothing: %q", r.Header.Get("Repr-Digest"))
	}
	f.do("GET", file, nil, "Range", "bytes=0-").problem(t, 416, "bad_request")
	f.do("GET", file, nil, "Range", "bytes=-5").problem(t, 416, "bad_request")
}

func TestFileFromDisk(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "game.nsp")
	data := bytes.Repeat([]byte("0123456789"), 1000)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	lib := server.NewMemoryLibrary("/api/lantern")
	app, err := lib.AddAppFile(lantern.App{Platform: "switch", TitleID: "0100AB1200010000", AppID: "0100AB1200010000", Type: "base", Name: ptr("Disk"), Format: "nsp"}, path)
	if err != nil {
		t.Fatal(err)
	}
	if app.Size != 10000 || app.SHA256 != hexSum(data) {
		t.Fatalf("hashed before it is listed: %+v", app)
	}
	f := newFixtureOver(t, lib, server.Options{})
	r := f.do("GET", app.File, nil, "Range", "bytes=9995-")
	if r.StatusCode != 206 || string(r.body) != "56789" {
		t.Fatalf("%d %q", r.StatusCode, r.body)
	}
	lib.RemoveApp(app.ID)
	f.do("GET", app.File, nil).problem(t, 404, "not_found")
}

func TestClientRoundTrip(t *testing.T) {
	f := newFixture(t, server.Options{})
	ctx := context.Background()
	c, err := client.New(f.ts.URL+"/", client.Options{Platform: "switch"})
	if err != nil {
		t.Fatal(err)
	}
	hello, err := c.Handshake(ctx)
	if err != nil || hello.UID != uid {
		t.Fatalf("%v %v", hello, err)
	}
	var count int
	for app, err := range c.Apps(ctx, client.ListOptions{PageSize: 3}) {
		if err != nil {
			t.Fatal(err)
		}
		if app.Platform != "switch" {
			t.Fatal("the client's platform")
		}
		count++
	}
	if count != 10 {
		t.Fatalf("%d apps", count)
	}
	dir := t.TempDir()
	for app, err := range c.Missing(ctx, client.MissingOptions{Want: []string{"update"}, Installed: []lantern.InstalledApp{{AppID: "0100CD3400020000"}}}) {
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Download(ctx, app, filepath.Join(dir, "update.nsp"), nil); err != nil {
			t.Fatal(err)
		}
		raw, _ := os.ReadFile(filepath.Join(dir, "update.nsp"))
		if hexSum(raw) != app.SHA256 {
			t.Fatal("the download is not the file")
		}
	}
	// a resumed download: the client sends a Range and If-Range, the server keeps to them
	apps := c.Apps(ctx, client.ListOptions{Query: "Copper Moth", Type: "base", Format: "xci"})
	for app, err := range apps {
		if err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(dir, "base.xci")
		if err := os.WriteFile(target+".part", demo.Blob("0100CD3400020000v0", 4000)[:1500], 0o600); err != nil {
			t.Fatal(err)
		}
		if err := c.Download(ctx, app, target, nil); err != nil {
			t.Fatal(err)
		}
		raw, _ := os.ReadFile(target)
		if hexSum(raw) != app.SHA256 {
			t.Fatal("the resumed download is not the file")
		}
	}
}

type failing struct {
	server.Library
	err error
}

func (l failing) Apps(context.Context) ([]lantern.App, error) { return nil, l.err }

func TestLibraryErrors(t *testing.T) {
	var told []error
	lib := failing{err: errors.New("disk on fire")}
	f := newFixtureOver(t, lib, server.Options{OnError: func(_ *http.Request, err error) { told = append(told, err) }})
	f.get("/apps").problem(t, 500, "internal")
	f.do("GET", "/.well-known/lantern", nil).problem(t, 500, "internal")
	if len(told) != 2 {
		t.Fatalf("told of %v", told)
	}
	body := f.get("/apps").body
	if strings.Contains(string(body), "fire") {
		t.Fatal("the failure's text leaks")
	}
	scanning := failing{err: server.Unavailable("Scanning.", 30)}
	g := newFixtureOver(t, scanning, server.Options{})
	r := g.get("/apps")
	r.problem(t, 503, "unavailable")
	if r.Header.Get("Retry-After") != "30" {
		t.Fatalf("Retry-After %q", r.Header.Get("Retry-After"))
	}
}

type panicking struct{ server.Library }

func (panicking) Apps(context.Context) ([]lantern.App, error) { panic("boom") }

func TestPanicIsA500(t *testing.T) {
	var told int
	f := newFixtureOver(t, panicking{}, server.Options{OnError: func(*http.Request, error) { told++ }})
	f.get("/apps").problem(t, 500, "internal")
	if told != 1 {
		t.Fatal("told once")
	}
}

type onlyID struct{ *server.MemoryLibrary }

func (l onlyID) Apps(ctx context.Context) ([]lantern.App, error) {
	apps, _ := l.MemoryLibrary.Apps(ctx)
	for i := range apps {
		apps[i].File = apps[i].File[strings.LastIndex(apps[i].File, "/")+1:]
	}
	return apps, nil
}

func TestFileGivenAsAnID(t *testing.T) {
	lib, _ := demo.Library()
	f := newFixtureOver(t, onlyID{lib}, server.Options{})
	page, _ := f.apps("")
	if !strings.HasPrefix(page.Items[0].File, "/api/lantern/v1/files/f_") {
		t.Fatalf("file %q", page.Items[0].File)
	}
	if r := f.do("GET", page.Items[0].File, nil); r.StatusCode != 200 {
		t.Fatal(r.StatusCode)
	}
}

func TestOtherBase(t *testing.T) {
	lib := server.NewMemoryLibrary("/lantern")
	if _, err := lib.AddAppBytes(lantern.App{Platform: "switch", TitleID: "0100AB1200010000", AppID: "0100AB1200010000", Type: "base", Name: ptr("A"), Format: "nsp"}, []byte("data")); err != nil {
		t.Fatal(err)
	}
	f := newFixtureOver(t, lib, server.Options{Base: "/lantern", Platforms: []string{"switch", "ps4", "switch"}})
	r := f.do("GET", "/lantern/v1/apps", nil)
	if r.StatusCode != 200 {
		t.Fatal(r.StatusCode)
	}
	h := f.do("GET", "/.well-known/lantern", nil)
	var hello lantern.Handshake
	h.json(t, &hello)
	if hello.Base != "/lantern" || !slices.Equal(hello.Platforms, []string{"ps4", "switch"}) {
		t.Fatalf("%s", h.body)
	}
	if f.do("GET", "/api/lantern/v1/apps", nil).StatusCode != 404 {
		t.Fatal("the old base is not served")
	}
}

func TestNew(t *testing.T) {
	lib := server.NewMemoryLibrary("/api/lantern")
	for name, opts := range map[string]server.Options{
		"no uid":         {Name: "x"},
		"a v1 uid":       {UID: "6ba7b810-9dad-11d1-80b4-00c04fd430c8", Name: "x"},
		"an upper uid":   {UID: strings.ToUpper(uid), Name: "x"},
		"no name":        {UID: uid},
		"a base":         {UID: uid, Name: "x", Base: "api"},
		"a slash base":   {UID: uid, Name: "x", Base: "/api/"},
		"page limit":     {UID: uid, Name: "x", PageLimit: 1001},
		"hsts":           {UID: uid, Name: "x", HSTSMaxAge: 100},
		"an origin":      {UID: uid, Name: "x", CORSOrigins: []string{"app.example.org"}},
		"an origin path": {UID: uid, Name: "x", CORSOrigins: []string{"https://app.example.org/x"}},
		"a platform":     {UID: uid, Name: "x", Platforms: []string{"Switch"}},
	} {
		if _, err := server.New(lib, opts); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := server.New(nil, server.Options{UID: uid, Name: "x"}); err == nil {
		t.Error("no library")
	}
}

func TestMemoryLibraryChecksItsApps(t *testing.T) {
	lib := server.NewMemoryLibrary("/api/lantern")
	ok := lantern.App{Platform: "switch", TitleID: "0100AB1200010000", AppID: "0100AB1200010000", Type: "base", Name: ptr("A"), Format: "nsp"}
	for name, mutate := range map[string]func(*lantern.App){
		"web":             func(a *lantern.App) { a.Platform = "web" },
		"a platform":      func(a *lantern.App) { a.Platform = "Switch" },
		"a title id":      func(a *lantern.App) { a.TitleID = "a b" },
		"switch title id": func(a *lantern.App) { a.TitleID = "0100ab1200010000" },
		"an app id":       func(a *lantern.App) { a.AppID = "" },
		"a type":          func(a *lantern.App) { a.Type = "Base" },
		"a format":        func(a *lantern.App) { a.Format = "NSP" },
		"requires":        func(a *lantern.App) { a.Requires = []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"} },
		"a token":         func(a *lantern.App) { a.Requires = []string{"-x"} },
		"a version":       func(a *lantern.App) { a.VersionCode = -1 },
	} {
		app := ok
		mutate(&app)
		if _, err := lib.AddAppBytes(app, []byte("x")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := lib.AddApp(ok, server.File{}); err == nil {
		t.Error("a file without its digest")
	}
	first, err := lib.AddAppBytes(ok, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	again := ok
	again.ID = first.ID
	if _, err := lib.AddAppBytes(again, []byte("y")); err == nil {
		t.Error("an id taken")
	}
}

func TestCORS(t *testing.T) {
	f := newFixture(t, server.Options{CORSOrigins: []string{"https://app.example.org"}})
	origin := "https://app.example.org"
	r := f.get("/apps?page_size=1", "Origin", origin)
	if r.Header.Get("Access-Control-Allow-Origin") != origin || !strings.Contains(r.Header.Get("Vary"), "Origin") ||
		r.Header.Get("Access-Control-Allow-Credentials") != "" || len(r.Header.Values("Set-Cookie")) != 0 {
		t.Fatalf("headers: %v", r.Header)
	}
	for _, h := range []string{"ETag", "Content-Range", "Repr-Digest", "Retry-After", "WWW-Authenticate", "Allow", "Accept-Ranges"} {
		if !strings.Contains(r.Header.Get("Access-Control-Expose-Headers"), h) {
			t.Fatalf("%s is not exposed: %q", h, r.Header.Get("Access-Control-Expose-Headers"))
		}
	}
	// errors carry them too
	e := f.get("/apps?sort=x", "Origin", origin)
	e.problem(t, 400, "bad_request")
	if e.Header.Get("Access-Control-Allow-Origin") != origin {
		t.Fatal("an error without CORS headers")
	}
	if f.do("GET", "/.well-known/lantern", nil, "Origin", origin).Header.Get("Access-Control-Allow-Origin") != origin {
		t.Fatal("the handshake")
	}
	// another origin gets none
	other := f.get("/apps?page_size=1", "Origin", "https://evil.example.net")
	if other.StatusCode != 200 || other.Header.Get("Access-Control-Allow-Origin") != "" || other.Header.Get("Access-Control-Expose-Headers") != "" {
		t.Fatal("an origin that is not allowed")
	}
	// a preflight: 204, no token, what was asked
	p := f.do("OPTIONS", "/api/lantern/v1/apps/missing", nil, "Origin", origin, "Access-Control-Request-Method", "POST",
		"Access-Control-Request-Headers", "authorization, content-type, lantern-platform, x-nothing, range")
	if p.StatusCode != 204 || p.Header.Get("Access-Control-Allow-Origin") != origin || len(p.body) != 0 {
		t.Fatalf("preflight: %d %v", p.StatusCode, p.Header)
	}
	allowed := p.Header.Get("Access-Control-Allow-Headers")
	for _, h := range []string{"Authorization", "Content-Type", "Lantern-Platform", "Range"} {
		if !strings.Contains(allowed, h) {
			t.Fatalf("%s: %q", h, allowed)
		}
	}
	if strings.Contains(allowed, "x-nothing") || strings.Contains(strings.ToLower(allowed), "x-nothing") {
		t.Fatal("a header this text does not give")
	}
	if m := p.Header["Access-Control-Max-Age"]; len(m) != 1 || m[0] != "600" {
		t.Fatal("Max-Age")
	}
	if p.Header.Get("Access-Control-Allow-Methods") == "" {
		t.Fatal("methods")
	}
	// a preflight of any route, even one that does not exist, even with Authorization asked
	if f.do("OPTIONS", "/api/lantern/v1/nothing", nil, "Origin", origin, "Access-Control-Request-Method", "DELETE").StatusCode != 204 {
		t.Fatal("a preflight of an unknown route")
	}
	pn := f.do("OPTIONS", "/.well-known/lantern", nil, "Origin", origin, "Access-Control-Request-Method", "GET", "Access-Control-Request-Private-Network", "true")
	if pn.Header.Get("Access-Control-Allow-Private-Network") != "true" {
		t.Fatal("private network")
	}
	// an OPTIONS that is not a preflight, or of an origin not allowed: 405
	f.do("OPTIONS", "/api/lantern/v1/apps", nil, "Origin", origin).problem(t, 405, "bad_request")
	f.do("OPTIONS", "/api/lantern/v1/apps", nil, "Origin", "https://evil.example.net", "Access-Control-Request-Method", "GET").problem(t, 405, "bad_request")
}

func TestCORSNoneByDefaultAndStar(t *testing.T) {
	f := newFixture(t, server.Options{})
	r := f.get("/apps?page_size=1", "Origin", "https://app.example.org")
	if r.Header.Get("Access-Control-Allow-Origin") != "" || strings.Contains(r.Header.Get("Vary"), "Origin") {
		t.Fatal("none until named")
	}
	g := newFixture(t, server.Options{CORSOrigins: []string{"*"}})
	r = g.get("/apps?page_size=1", "Origin", "https://anywhere.example.net")
	if r.Header.Get("Access-Control-Allow-Origin") != "*" || r.Header.Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("%v", r.Header)
	}
}

func TestHSTS(t *testing.T) {
	lib, _ := demo.Library()
	s, err := server.New(lib, server.Options{UID: uid, Name: "x"})
	if err != nil {
		t.Fatal(err)
	}
	tls := httptest.NewTLSServer(s)
	defer tls.Close()
	res, err := tls.Client().Get(tls.URL + "/.well-known/lantern")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if v := res.Header.Get("Strict-Transport-Security"); v != "max-age=31536000" {
		t.Fatalf("over TLS: %q", v)
	}
	plain := newFixture(t, server.Options{})
	if plain.do("GET", "/.well-known/lantern", nil).Header.Get("Strict-Transport-Security") != "" {
		t.Fatal("HSTS over plain HTTP")
	}
	behind := newFixture(t, server.Options{HSTS: true, HSTSMaxAge: 15552000})
	if behind.get("/apps").Header.Get("Strict-Transport-Security") != "max-age=15552000" {
		t.Fatal("HSTS behind a proxy")
	}
}

func TestDocumentsAreValid(t *testing.T) {
	f := newFixture(t, server.Options{Motd: "x"})
	f.do("GET", "/.well-known/lantern", nil).valid(t, "handshake")
	f.get("/apps").valid(t, "apps")
	f.get("/apps?sort=x").valid(t, "problem")
}

func TestOwnsAndPatterns(t *testing.T) {
	f := newFixture(t, server.Options{})
	if !f.s.Owns("/.well-known/lantern") || !f.s.Owns("/api/lantern/v1") || !f.s.Owns("/api/lantern/v1/apps") || f.s.Owns("/other") {
		t.Fatal("Owns")
	}
	if !slices.Equal(f.s.Patterns(), []string{"/.well-known/lantern", "/api/lantern/"}) || f.s.UID() != uid || f.s.Base() != "/api/lantern" || f.s.Name() != "Test shelf" {
		t.Fatal("accessors")
	}
}
