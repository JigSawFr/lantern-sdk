// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/fold"
)

// bodyLimit is a request document's largest body here, well within SPEC.md § 13's 32 MiB.
const bodyLimit = 1 << 20

// platforms are the platforms the server has something for (SPEC.md § 4.2): those of its apps, titles, homebrew and
// cheat sets that a server may serve (all but `web`, Annex A.7).
func (s *Server) platforms(r *http.Request, apps []lantern.App) ([]string, error) {
	if s.fixed != nil {
		return s.fixed, nil
	}
	found := map[string]bool{}
	for _, a := range apps {
		found[a.Platform] = true
	}
	if source := s.titleSource(); source != nil {
		all, err := source.Titles(r.Context(), nil)
		if err != nil {
			return nil, err
		}
		for _, t := range all {
			found[t.Platform] = true
		}
	}
	if source := s.homebrewSource(); source != nil {
		all, err := source.Homebrew(r.Context(), nil)
		if err != nil {
			return nil, err
		}
		for _, h := range all {
			found[h.Platform] = true
		}
	}
	if source := s.cheatSource(); source != nil {
		all, err := source.Cheats(r.Context())
		if err != nil {
			return nil, err
		}
		for _, c := range all {
			found[c.Platform] = true
		}
	}
	out := make([]string, 0, len(found))
	for p := range found {
		if p != "web" {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out, nil
}

// apps are the library's apps, their `file` completed with the base when it holds an id alone.
func (s *Server) apps(r *http.Request) ([]lantern.App, error) {
	apps, err := s.lib.Apps(r.Context())
	if err != nil {
		return nil, err
	}
	out := make([]lantern.App, 0, len(apps))
	for _, a := range apps {
		if a.Platform == "web" { // nothing is of `web` (Annex A.7)
			continue
		}
		if !strings.Contains(a.File, "/") {
			a.File = FilePath(s.base, a.File)
		}
		out = append(out, a)
	}
	return out, nil
}

// handleHandshake is the handshake (SPEC.md § 4.2): the same at /.well-known/lantern and at
// <base>/v1/, for every caller.
func (s *Server) handleHandshake(w http.ResponseWriter, r *http.Request, c *caller) *Problem {
	apps, err := s.apps(r)
	if err != nil {
		return s.fail(r, err)
	}
	platforms, err := s.platforms(r, apps)
	if err != nil {
		return s.fail(r, err)
	}
	features := s.features(c)
	limit := int64(s.limit)
	limits := &lantern.Limits{PageSize: &limit}
	if s.events != nil {
		heartbeat, streams, wait := int64(s.events.opts.Heartbeat), int64(s.events.opts.Streams), int64(s.events.opts.Wait)
		limits.Heartbeat, limits.EventStreams, limits.Wait = &heartbeat, &streams, &wait
	}
	if s.sync != nil {
		items := int64(s.sync.Limit())
		limits.SyncItems = &items
	}
	if s.saves != nil {
		body, size, kept := s.saveLimits.Body, s.saveLimits.Size, int64(s.saveLimits.Kept)
		limits.SaveBody, limits.SaveSize, limits.SavesKeptPerTitle = &body, &size, &kept
	}
	hello := lantern.Handshake{
		Schema: lantern.Schema, UID: s.uid, Name: s.name, Base: s.base, Versions: []int64{1},
		Platforms: platforms,
		Account:   s.accountDoc(c),
		Features:  features,
		Limits:    limits,
		Peers:     s.peersDoc(),
	}
	if s.accounts != nil {
		hello.Auth = &lantern.HandshakeAuth{BearerOnly: !s.boundOnly, Skew: int64(s.skew / time.Second)}
	}
	if s.software[0] != "" {
		name, version := s.software[0], s.software[1]
		hello.Software = &lantern.Software{Name: &name}
		if version != "" {
			hello.Software.Version = &version
		}
	}
	if s.motd != "" {
		motd, language := s.motd, s.language
		hello.Motd, hello.Language = &motd, &language
		w.Header().Set("Content-Language", language)
	}
	s.writeJSON(w, r, http.StatusOK, hello)
	return nil
}

// visibleApps are the apps the caller sees: those of a title its rating cap does not hide (SPEC.md § 5.6).
func (s *Server) visibleApps(r *http.Request) ([]lantern.App, error) {
	apps, err := s.apps(r)
	if err != nil {
		return nil, err
	}
	c := callerOf(r)
	if c.cap == nil {
		return apps, nil
	}
	hide, err := s.hider(r, c)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(apps, func(a lantern.App) bool { return hide(a.Platform, a.TitleID) }), nil
}

var appSorts = []string{"name", "added", "release"}

func epoch(text *string) int64 {
	if text == nil {
		return 0
	}
	t, err := time.Parse(time.RFC3339, *text)
	if err != nil {
		return 0
	}
	return t.Unix()
}

func appKey(sort string) func(lantern.App) sortKey {
	switch sort {
	case "added":
		return func(a lantern.App) sortKey { return sortKey{-epoch(a.Added), a.ID} }
	case "release": // no titles here: no app has a release, so they all come last, by id
		return func(a lantern.App) sortKey { return sortKey{int64(1), int64(0), a.ID} }
	}
	return func(a lantern.App) sortKey {
		name := ""
		if a.Name != nil {
			name = *a.Name
		}
		return sortKey{fold.Caseless(name), a.ID}
	}
}

func appSort(q map[string]string) (string, *Problem) {
	sort := q["sort"]
	if sort == "" {
		return "name", nil
	}
	if !slices.Contains(appSorts, sort) {
		return "", badRequest("sort is " + strings.Join(appSorts, ", ") + ".")
	}
	return sort, nil
}

func (s *Server) appsPage(w http.ResponseWriter, r *http.Request, q map[string]string, apps []lantern.App, scopeID, sort string) *Problem {
	size, p := pageSize(q["page_size"], s.size, s.limit)
	if p != nil {
		return p
	}
	pg, p := paginate(s.cursors, apps, appKey(sort), size, q["cursor"], scopeID)
	if p != nil {
		return p
	}
	total := int64(pg.total)
	doc := lantern.AppsPage{Schema: lantern.Schema, Items: pg.items, Total: &total}
	if doc.Items == nil {
		doc.Items = []lantern.App{}
	}
	if pg.next != "" {
		next := pg.next
		doc.Next = &next
	}
	s.writeJSON(w, r, http.StatusOK, doc)
	return nil
}

// handleApps is GET <base>/v1/apps (SPEC.md § 6.2).
func (s *Server) handleApps(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	platform, p := platformOf(r, q, false)
	if p != nil {
		return p
	}
	kind, titleID, text, format := q["type"], q["title_id"], q["q"], q["format"]
	if kind != "" && !lantern.WordPattern.MatchString(kind) {
		return badRequest("type is a lower-case word, such as base, update or dlc.")
	}
	if titleID != "" && !lantern.CoreIDPattern.MatchString(titleID) {
		return badRequest("title_id is 1 to 128 letters, digits, '.', '_' and '-'.")
	}
	if len(text) > 256 {
		return badRequest("q is 256 bytes at most.")
	}
	sort, p := appSort(q)
	if p != nil {
		return p
	}
	all, err := s.visibleApps(r)
	if err != nil {
		return s.fail(r, err)
	}
	var found []lantern.App
	for _, a := range all {
		name := ""
		if a.Name != nil {
			name = *a.Name
		}
		if (platform == "" || a.Platform == platform) && (kind == "" || a.Type == kind) &&
			(format == "" || a.Format == format) && (titleID == "" || a.TitleID == titleID) &&
			(text == "" || fold.Contains(name, text)) {
			found = append(found, a)
		}
	}
	return s.appsPage(w, r, q, found, scope("apps", platform, kind, format, titleID, text, sort), sort)
}

// document is a request document read as SPEC.md § 3.2 and § 12 say: 413 above the limit, 400 when it
// is not JSON, beyond SPEC.md § 13 or without an integer `schema`, 422 `unsupported_schema` for a
// schema this server cannot read. It gives the document as lantern.LoadJSON does.
func document(r *http.Request) (map[string]any, *Problem) {
	return documentOf(r, bodyLimit, nil)
}

// documentOf is document with its own limit on the body, and its own bounds on strings (nil: SPEC.md § 13's).
func documentOf(r *http.Request, limit int, caps map[string]int) (map[string]any, *Problem) {
	kind, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || kind != "application/json" || !(params["charset"] == "" || strings.EqualFold(params["charset"], "utf-8")) {
		return nil, badRequest("The body is application/json.")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, int64(limit)+1))
	if err != nil {
		return nil, badRequest("The body could not be read.")
	}
	if len(body) > limit {
		return nil, NewProblem(413, "too_large", "At most "+strconv.Itoa(limit)+" bytes here.")
	}
	value, err := lantern.LoadJSON(body, lantern.LoadOptions{Where: "the body", Limit: limit, Caps: caps})
	if err != nil {
		var de *lantern.DocumentError
		detail := "The body is not a document this server can read."
		if errors.As(err, &de) {
			detail += " " + de.Reason
		}
		return nil, badRequest(detail)
	}
	schema, err := lantern.SchemaOf(value, "the body")
	if err != nil {
		return nil, badRequest("The body is an object with an integer schema.")
	}
	if schema > lantern.Schema {
		p := NewProblem(422, "unsupported_schema", "This server reads schema "+strconv.Itoa(lantern.Schema)+" here, not "+strconv.FormatInt(schema, 10)+".")
		p.Title = "Unsupported schema"
		return nil, p
	}
	return value.(map[string]any), nil
}

// words reads an optional array of a missing request (`formats`, `satisfies`: SPEC.md § 6.3): nil
// when absent; 400 when it is not an array of at most 16 words of the form. An empty array is a
// filter, so it is not nil.
func words(doc map[string]any, name string, form interface{ MatchString(string) bool }) ([]string, *Problem) {
	raw, present := doc[name]
	if !present {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok || len(list) > lantern.MaxWords {
		return nil, badRequest(name + " is an array of at most 16 words.")
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		word, ok := item.(string)
		if !ok || !form.MatchString(word) {
			return nil, badRequest(name + " holds a word that is not of the form " + strconv.Quote(name) + " takes.")
		}
		out = append(out, word)
	}
	return out, nil
}

// handleMissing is POST <base>/v1/apps/missing (SPEC.md § 6.3).
func (s *Server) handleMissing(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	raw, p := document(r)
	if p != nil {
		return p
	}
	formats, p := words(raw, "formats", lantern.FormatWordPattern)
	if p != nil {
		return p
	}
	satisfies, p := words(raw, "satisfies", lantern.RequiresTokenPattern)
	if p != nil {
		return p
	}
	canonical, err := lantern.Canonical(raw)
	var req lantern.MissingRequest
	if err != nil || req.UnmarshalJSON(canonical) != nil {
		return badRequest("installed is a list of {app_id, version_code}, want a list.")
	}
	platform, p := platformOf(r, q, true)
	if p != nil {
		return p
	}
	for _, i := range req.Installed {
		if !lantern.CoreIDPattern.MatchString(i.AppID) || i.VersionCode < 0 {
			return badRequest("installed is a list of {app_id, version_code}.")
		}
	}
	if len(req.Want) == 0 {
		return badRequest("want lists base, update or dlc.")
	}
	for _, want := range req.Want {
		if want != "base" && want != "update" && want != "dlc" {
			return badRequest("want lists base, update or dlc.")
		}
	}
	sort, p := appSort(q)
	if p != nil {
		return p
	}
	all, err := s.visibleApps(r)
	if err != nil {
		return s.fail(r, err)
	}
	found := lantern.Missing(all, platform, req.Installed, req.Want, formats, satisfies)
	installed := make([][2]any, 0, len(req.Installed))
	for _, i := range req.Installed {
		installed = append(installed, [2]any{i.AppID, i.VersionCode})
	}
	slices.SortFunc(installed, func(a, b [2]any) int {
		if c := strings.Compare(a[0].(string), b[0].(string)); c != 0 {
			return c
		}
		return int(a[1].(int64) - b[1].(int64))
	})
	wants := slices.Clone(req.Want)
	slices.Sort(wants)
	scopeID := scope("missing", platform, installed, slices.Compact(wants), formats, satisfies, sort)
	return s.appsPage(w, r, q, found, scopeID, sort)
}

// handleFile is GET <base>/v1/files/{id} (SPEC.md § 6.6).
func (s *Server) handleFile(w http.ResponseWriter, r *http.Request) *Problem {
	id := argsOf(r)[0]
	if hidden, err := s.fileHidden(r, callerOf(r), id); err != nil {
		return s.fail(r, err)
	} else if hidden {
		return NotFound("No such file; read the app again.")
	}
	file, err := s.lib.File(r.Context(), id)
	if err != nil {
		return s.fail(r, err)
	}
	return s.serveFile(w, r, file)
}
