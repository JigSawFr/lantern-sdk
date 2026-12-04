// SPDX-License-Identifier: MIT

package server

import (
	"net/http"
	"slices"
	"strings"

	lantern "github.com/JigSawFr/lantern-sdk/go"
	"github.com/JigSawFr/lantern-sdk/go/internal/fold"
)

// Homebrew (SPEC.md § 8.5).

// withoutManifests is an entry as a listing shows it: the manifests left out, their digests kept (SPEC.md § 8.2).
func withoutManifests(e lantern.Homebrew) lantern.Homebrew {
	e.Package.Manifest = nil
	if e.Packages != nil {
		packages := make([]lantern.Package, len(e.Packages))
		for i, p := range e.Packages {
			p.Manifest = nil
			packages[i] = p
		}
		e.Packages = packages
	}
	return e
}

func homebrewKey(e lantern.Homebrew) sortKey {
	return sortKey{fold.Caseless(e.Name), e.Platform, e.ID}
}

func (s *Server) homebrewPage(w http.ResponseWriter, r *http.Request, q map[string]string, entries []lantern.Homebrew, scopeID string) *Problem {
	size, p := pageSize(q["page_size"], s.size, s.limit)
	if p != nil {
		return p
	}
	pg, p := paginate(s.cursors, entries, homebrewKey, size, q["cursor"], scopeID)
	if p != nil {
		return p
	}
	total := int64(pg.total)
	doc := lantern.HomebrewPage{Schema: lantern.Schema, Items: make([]lantern.Homebrew, 0, len(pg.items)), Total: &total}
	for _, e := range pg.items {
		doc.Items = append(doc.Items, withoutManifests(e))
	}
	if pg.next != "" {
		next := pg.next
		doc.Next = &next
	}
	s.writeJSON(w, r, http.StatusOK, doc)
	return nil
}

// handleHomebrewList is GET <base>/v1/homebrew (SPEC.md § 8.5).
func (s *Server) handleHomebrewList(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	platform, p := platformOf(r, q, false)
	if p != nil {
		return p
	}
	text, kind, genre := q["q"], q["kind"], q["genre"]
	if kind != "" && !lantern.WordPattern.MatchString(kind) {
		return badRequest("kind is a lower-case word, such as app, game, port or tool.")
	}
	if genre != "" && !lantern.WordPattern.MatchString(genre) {
		return badRequest("genre is a lower-case word, such as adventure or puzzle.")
	}
	if len(text) > 256 {
		return badRequest("q is 256 bytes at most.")
	}
	if sort := q["sort"]; sort != "" && sort != "name" {
		return badRequest("homebrew is sorted by name.")
	}
	all, err := s.homebrewSource().Homebrew(r.Context(), languagesOf(r))
	if err != nil {
		return s.fail(r, err)
	}
	cap := callerOf(r).cap
	var found []lantern.Homebrew
	for _, e := range all {
		if !lantern.HiddenByCap(e.Ratings, cap) && (platform == "" || e.Platform == platform) &&
			(kind == "" || e.EffectiveKind() == kind) && (genre == "" || slices.Contains(e.Genres, genre)) &&
			(text == "" || fold.Contains(e.Name, text)) {
			found = append(found, e)
		}
	}
	return s.homebrewPage(w, r, q, found, scope("homebrew", platform, text, kind, genre))
}

// handleHomebrewEntry is GET <base>/v1/homebrew/{id} (SPEC.md § 8.1).
func (s *Server) handleHomebrewEntry(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	platform, p := platformOf(r, q, false)
	if p != nil {
		return p
	}
	id, _ := r.Context().Value(argKey{}).(string)
	if !lantern.IsHomebrewID(id) {
		return NotFound("No such homebrew.")
	}
	all, err := s.homebrewSource().Homebrew(r.Context(), languagesOf(r))
	if err != nil {
		return s.fail(r, err)
	}
	cap := callerOf(r).cap
	var found []lantern.Homebrew
	for _, e := range all {
		if e.ID == id && (platform == "" || e.Platform == platform) && !lantern.HiddenByCap(e.Ratings, cap) {
			found = append(found, e)
		}
	}
	entry, p := oneOf(found, "homebrew")
	if p != nil {
		return p
	}
	schema := int64(lantern.Schema)
	entry.Schema = &schema
	s.writeJSON(w, r, http.StatusOK, entry)
	return nil
}

// handleHomebrewUpdates is POST <base>/v1/homebrew/updates (SPEC.md § 8.5).
func (s *Server) handleHomebrewUpdates(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	raw, p := document(r)
	if p != nil {
		return p
	}
	canonical, err := lantern.Canonical(raw)
	var req lantern.HomebrewUpdatesRequest
	if err != nil || req.UnmarshalJSON(canonical) != nil {
		return badRequest("installed is a list of {id, build}.")
	}
	platform, p := platformOf(r, q, true)
	if p != nil {
		return p
	}
	builds := map[string]int64{}
	for _, i := range req.Installed {
		if !lantern.IsHomebrewID(i.ID) || i.Build < 0 {
			return badRequest("installed is a list of {id, build}.")
		}
		if b, seen := builds[i.ID]; !seen || i.Build > b {
			builds[i.ID] = i.Build
		}
	}
	all, err := s.homebrewSource().Homebrew(r.Context(), languagesOf(r))
	if err != nil {
		return s.fail(r, err)
	}
	cap := callerOf(r).cap
	var newer []lantern.Homebrew
	for _, e := range all {
		if installed, ok := builds[e.ID]; ok && e.Platform == platform && e.Build > installed && !lantern.HiddenByCap(e.Ratings, cap) {
			newer = append(newer, e)
		}
	}
	pairs := make([][2]any, 0, len(builds))
	for id, build := range builds {
		pairs = append(pairs, [2]any{id, build})
	}
	slices.SortFunc(pairs, func(a, b [2]any) int { return strings.Compare(a[0].(string), b[0].(string)) })
	return s.homebrewPage(w, r, q, newer, scope("updates", platform, pairs))
}
