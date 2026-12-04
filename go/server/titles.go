// SPDX-License-Identifier: MIT

package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	lantern "github.com/JigSawFr/lantern-sdk/go"
)

// Changes (SPEC.md § 6.4), titles (§ 7) and sections (§ 6.5).

// oneOf is the one item found by id; 400 when several platforms have it (SPEC.md § 4.3).
func oneOf[T any](found []T, what string) (T, *Problem) {
	var zero T
	switch {
	case len(found) == 0:
		return zero, NotFound("No such " + what + " on this server.")
	case len(found) > 1:
		return zero, badRequest("Several platforms have it: name one (Lantern-Platform).")
	}
	return found[0], nil
}

// sinceToken is a token of /v1/changes (kind "s") or /v1/titles/changes (kind "t") at a journal's position.
func (s *Server) sinceToken(kind string, epoch string, position int64) string {
	return s.cursors.sealer.seal(kind, map[string]any{"e": epoch, "n": position})
}

// sincePosition is the position a token names: 400 when the server never gave it, 410 when it is too old for
// the journal (SPEC.md § 6.4).
func (s *Server) sincePosition(kind, token string, j Journal) (int64, *Problem) {
	raw, err := s.cursors.sealer.open(kind, token)
	if err != nil {
		return 0, badRequest("Unknown since token: one this server never gave.")
	}
	var payload struct {
		E string `json:"e"`
		N *int64 `json:"n"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil || payload.N == nil {
		return 0, badRequest("Unknown since token.")
	}
	if payload.E != j.Epoch() || *payload.N < j.Oldest() || *payload.N > j.Position() {
		return 0, Gone("Token too old for this server: read them all again.")
	}
	return *payload.N, nil
}

// handleChanges is GET <base>/v1/changes (SPEC.md § 6.4).
func (s *Server) handleChanges(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	j := s.journal()
	platform, p := platformOf(r, q, false)
	if p != nil {
		return p
	}
	// The position is read first, so that a change made while the answer is built is in the next one.
	token := s.sinceToken("s", j.Epoch(), j.Position())
	doc := lantern.Changes{Schema: lantern.Schema, Added: []lantern.App{}, Removed: []string{}, Since: token}
	if since, asked := q["since"]; asked {
		after, p := s.sincePosition("s", since, j)
		if p != nil {
			return p
		}
		added, removed, err := j.AppChanges(r.Context(), after, platform)
		if err != nil {
			return s.fail(r, err)
		}
		hide, err := s.hider(r, callerOf(r))
		if err != nil {
			return s.fail(r, err)
		}
		for _, a := range added {
			if a.Platform == "web" {
				continue
			}
			if !strings.Contains(a.File, "/") {
				a.File = FilePath(s.base, a.File)
			}
			if !hide(a.Platform, a.TitleID) {
				doc.Added = append(doc.Added, a)
			}
		}
		if removed != nil {
			doc.Removed = removed
		}
	}
	s.writeJSON(w, r, http.StatusOK, doc)
	return nil
}

// handleTitles is GET <base>/v1/titles?ids= (SPEC.md § 7.2).
func (s *Server) handleTitles(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	platform, p := platformOf(r, q, false)
	if p != nil {
		return p
	}
	var ids []string
	for _, id := range strings.Split(q["ids"], ",") {
		if id != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return badRequest("ids lists the title ids, comma-separated.")
	}
	if len(ids) > lantern.MaxTitlesAtOnce {
		return badRequest("At most 100 ids at once.")
	}
	for _, id := range ids {
		if !lantern.CoreIDPattern.MatchString(id) {
			return badRequest("A title id is 1 to 128 letters, digits, '.', '_' and '-'.")
		}
	}
	all, err := s.titleSource().Titles(r.Context(), languagesOf(r))
	if err != nil {
		return s.fail(r, err)
	}
	hide, err := s.hider(r, callerOf(r))
	if err != nil {
		return s.fail(r, err)
	}
	found := []lantern.Title{}
	known := map[string]bool{}
	for _, t := range all {
		if slices.Contains(ids, t.TitleID) && (platform == "" || t.Platform == platform) && !hide(t.Platform, t.TitleID) {
			found = append(found, t)
			known[t.TitleID] = true
		}
	}
	slices.SortFunc(found, func(a, b lantern.Title) int {
		if c := strings.Compare(a.Platform, b.Platform); c != 0 {
			return c
		}
		return strings.Compare(a.TitleID, b.TitleID)
	})
	unknown := []string{}
	for _, id := range ids {
		if !known[id] && !slices.Contains(unknown, id) {
			unknown = append(unknown, id)
		}
	}
	s.writeJSON(w, r, http.StatusOK, lantern.Titles{Schema: lantern.Schema, Titles: found, Unknown: unknown})
	return nil
}

// handleTitle is GET <base>/v1/titles/{title_id} (SPEC.md § 7.1).
func (s *Server) handleTitle(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	platform, p := platformOf(r, q, false)
	if p != nil {
		return p
	}
	id, _ := r.Context().Value(argKey{}).(string)
	all, err := s.titleSource().Titles(r.Context(), languagesOf(r))
	if err != nil {
		return s.fail(r, err)
	}
	hide, err := s.hider(r, callerOf(r))
	if err != nil {
		return s.fail(r, err)
	}
	var found []lantern.Title
	for _, t := range all {
		if t.TitleID == id && (platform == "" || t.Platform == platform) && !hide(t.Platform, t.TitleID) {
			found = append(found, t)
		}
	}
	title, p := oneOf(found, "title")
	if p != nil {
		return p
	}
	schema := int64(lantern.Schema)
	title.Schema = &schema
	s.writeJSON(w, r, http.StatusOK, title)
	return nil
}

// handleTitleChanges is GET <base>/v1/titles/changes (SPEC.md § 7.3).
func (s *Server) handleTitleChanges(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	platform, p := platformOf(r, q, false)
	if p != nil {
		return p
	}
	doc := lantern.TitleChanges{Schema: lantern.Schema, Titles: []lantern.Title{}, Removed: []lantern.RemovedTitle{}}
	since, asked := q["since"]
	j := s.journal()
	if j == nil { // no journal: every token is too old, and the token of now says so
		if asked {
			return Gone("This server keeps no journal: read the titles again.")
		}
		doc.Since = s.sinceToken("t", "", 0)
		s.writeJSON(w, r, http.StatusOK, doc)
		return nil
	}
	doc.Since = s.sinceToken("t", j.Epoch(), j.Position())
	if asked {
		after, p := s.sincePosition("t", since, j)
		if p != nil {
			return p
		}
		changed, removed, err := j.TitleChanges(r.Context(), after, platform, languagesOf(r))
		if err != nil {
			return s.fail(r, err)
		}
		hide, err := s.hider(r, callerOf(r))
		if err != nil {
			return s.fail(r, err)
		}
		for _, t := range changed {
			if !hide(t.Platform, t.TitleID) {
				doc.Titles = append(doc.Titles, t)
			}
		}
		if removed != nil {
			doc.Removed = removed
		}
	}
	s.writeJSON(w, r, http.StatusOK, doc)
	return nil
}

// handleMedia is GET <base>/v1/media/{name}: an image of a title on this origin, content-addressed (SPEC.md § 7.1,
// L-7.1-2), hidden like the titles that show it.
func (s *Server) handleMedia(w http.ResponseWriter, r *http.Request) *Problem {
	name, _ := r.Context().Value(argKey{}).(string)
	source, ok := s.lib.(MediaSource)
	if !ok {
		return NotFound("No such image.")
	}
	all, err := s.titleSource().Titles(r.Context(), nil)
	if err != nil {
		return s.fail(r, err)
	}
	hide, err := s.hider(r, callerOf(r))
	if err != nil {
		return s.fail(r, err)
	}
	suffix := "/v1/media/" + name
	shown := false
	for _, t := range all {
		images := append([]lantern.Image{}, t.Screenshots...)
		for _, i := range []*lantern.Image{t.Icon, t.Banner} {
			if i != nil {
				images = append(images, *i)
			}
		}
		for _, i := range images {
			shown = shown || (strings.HasSuffix(i.URL, suffix) && !hide(t.Platform, t.TitleID))
		}
	}
	if !shown {
		return NotFound("No such image.")
	}
	file, err := source.Media(r.Context(), name)
	if err != nil {
		return s.fail(r, err)
	}
	file.Immutable = true
	return s.serveFile(w, r, file)
}

// handleSections is GET <base>/v1/sections (SPEC.md § 6.5).
func (s *Server) handleSections(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	platform, p := platformOf(r, q, false)
	if p != nil {
		return p
	}
	shelves, err := s.sectionSource().Sections(r.Context(), languagesOf(r))
	if err != nil {
		return s.fail(r, err)
	}
	all, err := s.visibleApps(r)
	if err != nil {
		return s.fail(r, err)
	}
	apps := map[string]lantern.App{}
	for _, a := range all {
		apps[a.ID] = a
	}
	doc := lantern.Sections{Schema: lantern.Schema, Sections: []lantern.Section{}}
	for _, section := range shelves {
		ids := []string{}
		for _, id := range section.Apps {
			if a, ok := apps[id]; ok && (platform == "" || a.Platform == platform) && !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
		if len(ids) > 0 { // a shelf of nothing this caller sees is left out
			doc.Sections = append(doc.Sections, lantern.Section{ID: section.ID, Title: section.Title, Apps: ids})
		}
	}
	s.writeJSON(w, r, http.StatusOK, doc)
	return nil
}
